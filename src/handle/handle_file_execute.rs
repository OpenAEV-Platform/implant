use std::time::Instant;

use crate::api::manage_inject::InjectorContractPayload;
use crate::api::Client;
use crate::handle::handle_file::{handle_execution_file, handle_file};
use crate::handle::InjectContext;

pub fn handle_file_execute(
    inject_context: &InjectContext,
    api: &Client,
    contract_payload: &InjectorContractPayload,
    inject_authorisation: Option<&str>,
    max_size: usize,
    started_at: Instant,
) {
    let InjectorContractPayload {
        executable_file, ..
    } = contract_payload;
    let handle_file = handle_file(
        inject_context,
        api,
        executable_file,
        inject_authorisation,
        false,
        started_at,
    );
    match handle_file {
        Ok(filename) => {
            handle_execution_file(inject_context, api, &filename, max_size, started_at);
        }
        Err(_) => {
            // Nothing to do here as handle by handle_file
        }
    }
}
