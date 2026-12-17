use crate::api::manage_inject::InjectorContractPayload;
use crate::api::Client;
use crate::handle::handle_file::handle_file;
use crate::handle::handle_file_drop::handle_file_drop;
use crate::handle::InjectContext;
use crate::process::file_exec::get_output_path;
use crate::tests::handle::platform::{
    duration_since_five_seconds_ago, mock_callback, started_five_seconds_ago, AGENT_ID, INJECT_ID,
    TENANT_ID, TOKEN,
};
use mockito::{Matcher, Mock, ServerGuard};
use serde_json::json;
use std::fs;
use std::time::Instant;

const DOCUMENT_ID: &str = "document";
const AUTHORISATION: &str = "authorisation";

fn mock_document(server: &mut ServerGuard, filename: &str) -> Mock {
    server
        .mock(
            "POST",
            format!("/api/tenants/{TENANT_ID}/injects/{INJECT_ID}/attachment/document").as_str(),
        )
        .match_body(Matcher::Json(json!({
            "attachment_id": DOCUMENT_ID,
            "authorisation": AUTHORISATION,
        })))
        .with_status(200)
        .with_header(
            "content-disposition",
            &format!("attachment; filename=\"{filename}\""),
        )
        .with_body("payload")
        .create()
}

fn inject_context() -> InjectContext {
    InjectContext {
        inject_id: INJECT_ID.to_string(),
        agent_id: AGENT_ID.to_string(),
        tenant_id: TENANT_ID.to_string(),
    }
}

fn payload_path(filename: &str) -> std::path::PathBuf {
    let path = get_output_path(filename).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

#[test]
fn test_handle_file_keeps_downloaded_file_for_execution() {
    // -- PREPARE --
    let filename = "handle-file-keeps.sh";
    let path = payload_path(filename);
    let mut server = mockito::Server::new();
    let _document = mock_document(&mut server, filename);
    let _callback = mock_callback(&mut server, Matcher::Any);
    let client = Client::new(server.url(), TOKEN.to_string(), false, false);

    // -- EXECUTE --
    let result = handle_file(
        &inject_context(),
        &client,
        &Some(DOCUMENT_ID.to_string()),
        Some(AUTHORISATION),
        false,
        Instant::now(),
    );

    // -- ASSERT --
    assert_eq!(result.unwrap(), filename);
    assert!(path.exists(), "the executable must still be there to run");

    // -- CLEAN --
    fs::remove_file(path).unwrap();
}

#[test]
fn test_handle_file_drop_deletes_downloaded_file_and_sends_time_since_start() {
    // -- PREPARE --
    let filename = "handle-file-drop-deletes.txt";
    let path = payload_path(filename);
    let mut server = mockito::Server::new();
    let _document = mock_document(&mut server, filename);
    let trace_with_time_since_start = mock_callback(&mut server, duration_since_five_seconds_ago());
    let client = Client::new(server.url(), TOKEN.to_string(), false, false);
    let payload: InjectorContractPayload = serde_json::from_value(json!({
        "payload_type": "FileDrop",
        "file_drop_file": DOCUMENT_ID,
    }))
    .unwrap();

    // -- EXECUTE --
    handle_file_drop(
        &inject_context(),
        &client,
        &payload,
        Some(AUTHORISATION),
        started_five_seconds_ago(),
    );

    // -- ASSERT --
    assert!(!path.exists(), "a dropped file is deleted after download");
    trace_with_time_since_start.assert();
}
