use crate::api::manage_inject::InjectorContractPayload;
use crate::api::Client;
use crate::handle::InjectContext;
use crate::handle_payload;
use crate::tests::handle::platform::{AGENT_ID, INJECT_ID, TENANT_ID, TOKEN};
use mockito::Matcher;
use serde_json::json;
use std::time::Instant;

fn callback_path() -> String {
    format!("/api/tenants/{TENANT_ID}/injects/execution/{AGENT_ID}/callback/{INJECT_ID}")
}

#[test]
fn test_handle_payload_without_inject_authorisation_reports_error_and_runs_nothing() {
    // -- PREPARE --
    let mut server = mockito::Server::new();
    let document = server
        .mock(
            "POST",
            format!("/api/tenants/{TENANT_ID}/injects/{INJECT_ID}/attachment/document").as_str(),
        )
        .expect(0)
        .create();
    let error_trace = server
        .mock("POST", callback_path().as_str())
        .match_body(Matcher::AllOf(vec![
            Matcher::Regex(r#""execution_status":"ERROR""#.to_string()),
            Matcher::Regex(r#""execution_action":"complete""#.to_string()),
            Matcher::Regex("no inject authorisation".to_string()),
        ]))
        .with_status(200)
        .with_body(json!({ "inject_id": INJECT_ID }).to_string())
        .expect(1)
        .create();
    let execution_traces = server
        .mock("POST", callback_path().as_str())
        .match_body(Matcher::Regex(
            r#""execution_action":"(prerequisite_check|prerequisite_execution|command_execution|cleanup_execution)""#
                .to_string(),
        ))
        .with_status(200)
        .with_body(json!({ "inject_id": INJECT_ID }).to_string())
        .expect(0)
        .create();
    let client = Client::new(server.url(), TOKEN.to_string(), false, false);
    let payload: InjectorContractPayload = serde_json::from_value(json!({
        "payload_type": "Command",
        "command_executor": "sh",
        "command_content": "echo ok",
        "payload_arguments": [
            { "type": "document", "key": "file", "default_value": "document" }
        ],
        "payload_prerequisites": [
            { "executor": "sh", "get_command": "echo prerequisite" }
        ],
        "payload_cleanup_executor": "sh",
        "payload_cleanup_command": "echo cleanup",
    }))
    .unwrap();

    // -- EXECUTE --
    handle_payload(
        &InjectContext {
            inject_id: INJECT_ID.to_string(),
            agent_id: AGENT_ID.to_string(),
            tenant_id: TENANT_ID.to_string(),
        },
        &client,
        &payload,
        None,
        Instant::now(),
        1000000,
    );

    // -- ASSERT --
    document.assert();
    error_trace.assert();
    execution_traces.assert();
}
