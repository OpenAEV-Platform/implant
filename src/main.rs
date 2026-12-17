use clap::Parser;
use log::{error, info};
use std::env;
use std::fs::create_dir_all;
use std::ops::Deref;
use std::panic;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use crate::api::manage_inject::{InjectorContractPayload, UpdateInput};
use crate::api::retry::{RetryPolicy, DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_RETRY_BUDGET_SECS};
use crate::api::Client;
use crate::common::constants::{STATUS_ERROR, STATUS_INFO};
use crate::common::error_model::Error;
use crate::handle::handle_command::{compute_command, handle_command, handle_execution_command};
use crate::handle::handle_dns_resolution::handle_dns_resolution;
use crate::handle::handle_file_drop::handle_file_drop;
use crate::handle::handle_file_execute::handle_file_execute;
use crate::handle::{ExecutionParam, InjectContext};

mod api;
mod common;
mod handle;
mod process;

#[cfg(test)]
mod tests;

pub static THREADS_CONTROL: AtomicBool = AtomicBool::new(true);
const ENV_PRODUCTION: &str = "production";
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    // short: d for destination
    #[arg(short = 'd', long)]
    uri: String,
    #[arg(short, long)]
    token: String,
    #[arg(short = 's', long)]
    unsecured_certificate: String,
    #[arg(short, long)]
    with_proxy: String,
    #[arg(short, long)]
    agent_id: String,
    #[arg(short, long)]
    inject_id: String,
    #[arg(long)]
    inject_authorisation: Option<String>,
    #[arg(short = 'e', long)]
    tenant_id: String,
    #[arg(short, long, default_value = "1000000")]
    max_size: Option<usize>,
    /// Timeout of one request to the platform, in seconds
    #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_SECS)]
    request_timeout: u64,
    /// Time spent retrying a request on transport errors, 5xx and 429, in seconds
    #[arg(long, default_value_t = DEFAULT_RETRY_BUDGET_SECS)]
    retry_budget: u64,
}

impl Args {
    fn client(&self) -> Client {
        Client::with_retry_policy(
            self.uri.clone(),
            self.token.clone(),
            self.unsecured_certificate == "true",
            self.with_proxy == "true",
            RetryPolicy::from_secs(self.request_timeout, self.retry_budget),
        )
    }
}

// Get and log all errors from the implant execution
pub fn set_error_hook() {
    panic::set_hook(Box::new(|panic_info| {
        let (filename, line) = panic_info
            .location()
            .map(|loc| (loc.file(), loc.line()))
            .unwrap_or(("<unknown>", 0));

        let cause = panic_info
            .payload()
            .downcast_ref::<String>()
            .map(String::deref);

        let cause = cause.unwrap_or_else(|| {
            panic_info
                .payload()
                .downcast_ref::<&str>()
                .copied()
                .unwrap_or("<cause unknown>")
        });
        error!("An error occurred in file {filename:?} line {line:?}: {cause:?}");
        // Send the error and logs to OpenAEV for the inject and agent concerned
        let args = Args::parse();
        let api = args.client();
        let _ = api.update_status(
            &InjectContext {
                agent_id: args.agent_id,
                inject_id: args.inject_id,
                tenant_id: args.tenant_id,
            },
            UpdateInput {
                execution_message: String::from(cause),
                execution_status: String::from(STATUS_ERROR),
                execution_duration: 0,
                execution_action: String::from("complete"),
            },
        );
    }));
}

pub fn mode() -> String {
    env::var("env").unwrap_or_else(|_| ENV_PRODUCTION.into())
}

pub fn handle_payload(
    inject_context: &InjectContext,
    api: &Client,
    contract_payload: &InjectorContractPayload,
    inject_authorisation: Option<&str>,
    started_at: Instant,
    max_size: usize,
) {
    let mut prerequisites_code = 0;
    // region download files parameters
    if let Some(slice_arguments) = contract_payload.payload_arguments.as_deref() {
        // println!("Slice reference exists. Length: {}", slice_arguments.len());
        for argument in slice_arguments {
            // println!("Arg ID: {}", argument.key);
            if argument.r#type == "document" {
                // Download the file
                match &argument.default_value {
                    None => {
                        // Nothing to do but strange.
                    }
                    Some(uri) => {
                        // The payload needs this document: without it, nothing runs.
                        if let Err(err) = api.download_file(
                            uri,
                            &inject_context.inject_id,
                            inject_context.tenant_id.clone(),
                            inject_authorisation,
                            false,
                        ) {
                            let message = format!(
                                "Fail downloading document of argument {:?}: {err}",
                                argument.key
                            );
                            error!("{message}");
                            let _ = api.update_status(
                                inject_context,
                                UpdateInput {
                                    execution_message: message,
                                    execution_status: String::from(STATUS_ERROR),
                                    execution_duration: started_at.elapsed().as_millis(),
                                    execution_action: String::from("complete"),
                                },
                            );
                            return;
                        }
                    }
                }
            }
        }
    }
    // endregion
    // region prerequisite execution
    let prerequisites_data = &contract_payload.payload_prerequisites;
    let empty_prerequisites = vec![];
    let prerequisites = match prerequisites_data {
        None => &empty_prerequisites,
        Some(args) => args,
    };
    for prerequisite in prerequisites.iter() {
        let mut check_status = 1;
        let check_cmd = &prerequisite.check_command;
        if check_cmd.is_some() && !check_cmd.clone().unwrap().is_empty() {
            let check_prerequisites = compute_command(check_cmd.as_ref().unwrap());
            check_status = handle_execution_command(
                &ExecutionParam {
                    semantic: String::from("prerequisite_check"),
                    inject_context: inject_context.clone(),
                    max_size,
                },
                api,
                &check_prerequisites,
                &prerequisite.executor,
                true,
                started_at,
            );
        }
        // If exit 0, prerequisite are already satisfied
        if check_status != 0 {
            let install_prerequisites = compute_command(&prerequisite.get_command);
            prerequisites_code += handle_execution_command(
                &ExecutionParam {
                    semantic: String::from("prerequisite_execution"),
                    inject_context: inject_context.clone(),
                    max_size,
                },
                api,
                &install_prerequisites,
                &prerequisite.executor,
                false,
                started_at,
            );
        }
    }
    // endregion
    // region implant execution
    // If prerequisites succeed to be executed, execute the command.
    if prerequisites_code == 0 {
        let payload_type = &contract_payload.payload_type;
        match payload_type.as_str() {
            "Command" => {
                handle_command(inject_context, api, contract_payload, max_size, started_at)
            }
            "DnsResolution" => {
                handle_dns_resolution(inject_context, api, contract_payload, started_at)
            }
            "Executable" => handle_file_execute(
                inject_context,
                api,
                contract_payload,
                inject_authorisation,
                max_size,
                started_at,
            ),
            "FileDrop" => handle_file_drop(
                inject_context,
                api,
                contract_payload,
                inject_authorisation,
                started_at,
            ),
            // "NetworkTraffic" => {}, // Not implemented yet
            _ => {
                let _ = api.update_status(
                    inject_context,
                    UpdateInput {
                        execution_message: String::from("Payload execution type not supported."),
                        execution_status: String::from(STATUS_ERROR),
                        execution_duration: started_at.elapsed().as_millis(),
                        execution_action: String::from("command_execution"),
                    },
                );
            }
        }
    }
    // endregion
    // region cleanup execution
    // Cleanup command will be executed independently of the previous commands success.
    let cleanup = contract_payload.payload_cleanup_command.clone();
    if let Some(ref cleanup_value) = cleanup {
        if !cleanup_value.is_empty() {
            let executable_cleanup = compute_command(cleanup_value);
            let executor = contract_payload.payload_cleanup_executor.clone().unwrap();
            let _ = handle_execution_command(
                &ExecutionParam {
                    semantic: String::from("cleanup_execution"),
                    inject_context: inject_context.clone(),
                    max_size,
                },
                api,
                &executable_cleanup,
                &executor,
                false,
                started_at,
            );
        }
    }
    // endregion
    let _ = api.update_status(
        inject_context,
        UpdateInput {
            execution_message: String::from("Payload completed"),
            execution_status: String::from(STATUS_INFO),
            execution_duration: started_at.elapsed().as_millis(),
            execution_action: String::from("complete"),
        },
    );
}

/// Fetches the inject payload; on a definitive failure, reports an ERROR trace naming the
/// failure (transport error or HTTP status) and returns None.
pub fn fetch_payload(
    api: &Client,
    inject_id: &str,
    agent_id: &str,
    tenant_id: &str,
    started_at: Instant,
) -> Option<InjectorContractPayload> {
    match api.get_executable_payload(inject_id, agent_id, tenant_id) {
        Ok(contract_payload) => Some(contract_payload),
        Err(err) => {
            let message = format!("Fail getting payload: {err}");
            error!("{message}");
            let _ = api.update_status(
                &InjectContext {
                    agent_id: agent_id.to_string(),
                    inject_id: inject_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                },
                UpdateInput {
                    execution_message: message,
                    execution_status: String::from(STATUS_ERROR),
                    execution_duration: started_at.elapsed().as_millis(),
                    execution_action: String::from("complete"),
                },
            );
            None
        }
    }
}

fn main() -> Result<(), Error> {
    set_error_hook();
    let started_at = Instant::now();
    let current_exe_path = env::current_exe().unwrap();
    let parent_path = current_exe_path.parent().unwrap();
    let _logger_file = common::logger::init_logger(parent_path);

    // Resolve the payloads path and create it on the fly
    let folder_name = parent_path.file_name().unwrap().to_str().unwrap();
    let payloads_path = parent_path
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("payloads")
        .join(folder_name);
    create_dir_all(payloads_path).expect("Unable to create payload directory");

    // region Process execution

    let args = Args::parse();
    info!("Starting OpenAEV implant {} {}", VERSION, mode());
    let api = args.client();
    let contract_payload = match fetch_payload(
        &api,
        &args.inject_id,
        &args.agent_id,
        &args.tenant_id,
        started_at,
    ) {
        Some(contract_payload) => contract_payload,
        None => std::process::exit(1),
    };
    handle_payload(
        &InjectContext {
            agent_id: args.agent_id.clone(),
            inject_id: args.inject_id.clone(),
            tenant_id: args.tenant_id.clone(),
        },
        &api,
        &contract_payload,
        args.inject_authorisation.as_deref(),
        started_at,
        args.max_size.unwrap(),
    );
    // endregion
    Ok(())
}
