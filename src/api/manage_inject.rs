use super::retry::send_with_retry;
use super::Client;
use crate::common::error_model::Error;
use crate::handle::InjectContext;
use crate::process::exec_utils::decode_filename;
use crate::process::file_exec::get_output_path;
use log::{error, info};
use mailparse::{parse_content_disposition, parse_header};
use reqwest::blocking::Response;
use reqwest::header::CONTENT_DISPOSITION;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::{fs, io};

pub fn write_response<W>(writer: W, response: reqwest::blocking::Response) -> std::io::Result<u64>
where
    W: Write,
{
    let mut writer = BufWriter::new(writer);
    let content = response
        .error_for_status()
        .map_err(io::Error::other)?
        .bytes()
        .map_err(io::Error::other)?
        .as_ref()
        .to_owned();
    io::copy(&mut content.as_slice(), &mut writer)
}

#[derive(Debug, Deserialize)]
pub struct PayloadArg {
    pub r#type: String,
    pub key: String,
    pub description: Option<String>,
    pub default_value: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PayloadPrerequisite {
    pub executor: String,
    pub get_command: String,
    pub check_command: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct InjectorContractPayload {
    pub payload_id: Option<String>,
    pub payload_type: String,
    pub payload_arguments: Option<Vec<PayloadArg>>,
    // FileDrop
    pub file_drop_file: Option<String>,
    // Executable
    pub executable_file: Option<String>,
    // DnsResolution
    pub dns_resolution_hostname: Option<String>,
    // Prerequisites
    pub payload_prerequisites: Option<Vec<PayloadPrerequisite>>,
    // Command
    pub command_executor: Option<String>,
    pub command_content: Option<String>,
    // Cleanup
    pub payload_cleanup_executor: Option<String>,
    pub payload_cleanup_command: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateInjectResponse {
    #[allow(dead_code)]
    pub inject_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct UpdateInput {
    pub execution_message: String,
    pub execution_status: String,
    pub execution_action: String,
    pub execution_duration: u128,
}

impl Client {
    pub fn get_executable_payload(
        &self,
        inject_id: &str,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<InjectorContractPayload, Error> {
        let route =
            format!("/api/tenants/{tenant_id}/injects/{inject_id}/{agent_id}/executable-payload");
        let response = send_with_retry(
            self.retry_policy(),
            &format!("payload fetch for inject id: {inject_id:?}"),
            false,
            || self.get(&route),
        )?;
        response
            .json::<InjectorContractPayload>()
            .map_err(|e| Error::Internal(format!("invalid payload answer: {e}")))
    }

    pub fn update_status(
        &self,
        inject_context: &InjectContext,
        input: UpdateInput,
    ) -> Result<UpdateInjectResponse, Error> {
        let InjectContext {
            inject_id,
            agent_id,
            tenant_id,
        } = inject_context;
        let post_data = json!(input);
        let route =
            format!("/api/tenants/{tenant_id}/injects/execution/{agent_id}/callback/{inject_id}");
        let what = format!(
            "status update {:?} for inject id: {inject_id:?} and agent id: {agent_id:?}",
            input.execution_action
        );
        let response = send_with_retry(self.retry_policy(), &what, true, || {
            self.post(&route).json(&post_data)
        })?;
        info!("response {} to {what}", response.status());
        response.json::<UpdateInjectResponse>().map_err(|e| {
            error!("invalid answer to {what}: {e}");
            Error::Internal(e.to_string())
        })
    }

    /// Downloads a document of the inject (dropped file, executable, document argument)
    pub fn download_file(
        &self,
        document_id: &String,
        inject_id: &str,
        tenant_id: String,
        inject_authorisation: Option<&str>,
        in_memory: bool,
    ) -> Result<String, Error> {
        let authorisation = inject_authorisation.ok_or_else(|| {
            Error::Internal(format!(
                "no inject authorisation to download document {document_id:?}"
            ))
        })?;
        match self
            .post(&format!(
                "/api/tenants/{tenant_id}/injects/{inject_id}/attachment/document"
            ))
            .json(&json!({
                "attachment_id": document_id,
                "authorisation": authorisation,
            }))
            .send()
        {
            Ok(response) => {
                if response.status().is_success() {
                    let name = extract_filename(&response)?;
                    let decoded_name = decode_filename(&name)?;
                    // Rejects any traversal in the server-supplied filename.
                    let output_path = get_output_path(&decoded_name)?;
                    if in_memory {
                        let buf = BufWriter::new(Vec::new());
                        let _ = write_response(buf, response);
                        Ok(decoded_name)
                    } else {
                        let output_file = File::create(output_path.clone())?;
                        let file_write = write_response(output_file, response);
                        match file_write {
                            Ok(_) => Ok(decoded_name),
                            Err(err) => {
                                let _ = fs::remove_file(output_path.clone());
                                Err(Error::Io(err))
                            }
                        }
                    }
                } else {
                    let msg = response
                        .text()
                        .unwrap_or_else(|_| "Unknown error".to_string());
                    Err(Error::Api(msg))
                }
            }
            Err(err) => Err(Error::Internal(err.to_string())),
        }
    }
}

fn extract_filename(response: &Response) -> Result<String, Error> {
    let content_disposition = response
        .headers()
        .get(CONTENT_DISPOSITION)
        .and_then(|val| val.to_str().ok())
        .unwrap_or("");

    let content_to_parse = format!("Content-Disposition: {content_disposition}");
    let (parsed, _) = parse_header(content_to_parse.as_bytes())
        .map_err(|_| Error::Internal("Failed to parse Content-Disposition".to_string()))?;
    let dis = parse_content_disposition(&parsed.get_value());

    dis.params
        .get("filename")
        .map(|s| s.to_string())
        .ok_or_else(|| Error::Internal("Filename not found".to_string()))
}
