use std::time::Instant;

use crate::api::manage_inject::InjectorContractPayload;
use crate::api::Client;
use crate::handle::handle_file::handle_file;
use crate::handle::InjectContext;
use crate::process::file_exec::delete_file;

pub fn handle_file_drop(
    inject_context: &InjectContext,
    api: &Client,
    contract_payload: &InjectorContractPayload,
    inject_authorisation: Option<&str>,
    started_at: Instant,
) {
    let InjectorContractPayload { file_drop_file, .. } = contract_payload;
    if let Ok(filename) = handle_file(
        inject_context,
        api,
        file_drop_file,
        inject_authorisation,
        false,
        started_at,
    ) {
        let _ = delete_file(&filename);
    }
}
