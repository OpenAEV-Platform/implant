#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::process::ExitStatusExt;

use std::process::{ExitStatus, Output};

use crate::common::constants::*;
use crate::common::execution_result::manage_result;

// -- HELPERS --

fn make_output(exit_code: i32, stdout: &str, stderr: &str) -> Output {
    #[cfg(windows)]
    let status = ExitStatus::from_raw(exit_code as u32);
    #[cfg(unix)]
    let status = ExitStatus::from_raw(exit_code << 8);
    Output {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

// -- CROSS-CUTTING RULES (ALL OS) --

#[test]
fn test_success() {
    let output = make_output(0, "ok", "");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_SUCCESS);
    assert_eq!(result.exit_code, 0);
}

#[test]
fn test_warning_when_stderr_non_empty() {
    let output = make_output(0, "ok", "some warning");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_WARNING);
}

#[test]
fn test_pre_check_success_on_code_1() {
    let output = make_output(1, "", "stderr");
    let result = manage_result(output, true, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_SUCCESS);
}

// -- CMD (WINDOWS) --

#[test]
#[cfg(windows)]
fn test_cmd_exit_codes() {
    let output = make_output(1, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_ERROR);

    let output = make_output(5, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_ACCESS_DENIED);

    let output = make_output(9009, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_NOT_FOUND);

    let output = make_output(1460, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_TIMEOUT);

    let output = make_output(42, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_CMD).unwrap();
    assert_eq!(result.status, STATUS_ERROR);
}

// -- POWERSHELL (WINDOWS) --

#[test]
#[cfg(windows)]
fn test_powershell_exit_codes() {
    let output = make_output(1, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_ERROR);

    let output = make_output(5, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_ACCESS_DENIED);

    let output = make_output(126, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_CANNOT_BE_EXECUTED);

    let output = make_output(127, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_NOT_FOUND);

    let output = make_output(-1073741510, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_INTERRUPTED);

    let output = make_output(99, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.status, STATUS_ERROR);
}

// -- BASH/SH ON WINDOWS --

#[test]
#[cfg(windows)]
fn test_bash_windows_exit_codes() {
    let output = make_output(1, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_ERROR);

    let output = make_output(2, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_INVALID_USAGE);

    let output = make_output(5, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_ACCESS_DENIED);

    let output = make_output(124, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_TIMEOUT);

    let output = make_output(126, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_CANNOT_BE_EXECUTED);

    let output = make_output(127, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_NOT_FOUND);

    let output = make_output(130, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_INTERRUPTED);

    let output = make_output(42, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_BASH).unwrap();
    assert_eq!(result.status, STATUS_ERROR);
}

// -- UNIX (BASH/SH) --

#[test]
#[cfg(unix)]
fn test_unix_exit_codes() {
    let output = make_output(1, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_ERROR);

    let output = make_output(2, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_INVALID_USAGE);

    let output = make_output(77, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_ACCESS_DENIED);

    let output = make_output(124, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_TIMEOUT);

    let output = make_output(126, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_CANNOT_BE_EXECUTED);

    let output = make_output(127, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_COMMAND_NOT_FOUND);

    let output = make_output(130, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_INTERRUPTED);

    let output = make_output(42, "", "stderr");
    let result = manage_result(output, false, EXECUTOR_SH).unwrap();
    assert_eq!(result.status, STATUS_ERROR);
}

// Base64 obfuscation runs the payload as `powershell -Enc`. Windows PowerShell
// then writes the error stream as CLIXML when stderr is redirected. The same
// payload in plain text reports the error text below (issue 72).
#[test]
fn test_base64_obfuscation_clixml_stderr() {
    let clixml = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN><MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\"><AV>Preparing modules for first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj><Obj S=\"progress\" RefId=\"1\"><TNRef RefId=\"0\" /><MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\"><AV>Preparing modules for first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj><S S=\"Error\">Invoke-WebRequest : Unable to connect to the remote server_x000D__x000A_</S><S S=\"Error\">At line:2 char:1_x000D__x000A_</S><S S=\"Error\">+ Invoke-WebRequest -Uri http://127.0.0.1 -Method POST -Body $content_x000D__x000A_</S><S S=\"Error\">+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~_x000D__x000A_</S><S S=\"Error\">    + CategoryInfo          : NotSpecified: (:) [Invoke-WebRequest], WebException_x000D__x000A_</S><S S=\"Error\">    + FullyQualifiedErrorId : System.Net.WebException,Microsoft.PowerShell.Commands.InvokeWebRequestCommand_x000D__x000A_</S><S S=\"Error\"> _x000D__x000A_</S></Objs>";
    let expected = "Invoke-WebRequest : Unable to connect to the remote server\r\nAt line:2 char:1\r\n+ Invoke-WebRequest -Uri http://127.0.0.1 -Method POST -Body $content\r\n+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n    + CategoryInfo          : NotSpecified: (:) [Invoke-WebRequest], WebException\r\n    + FullyQualifiedErrorId : System.Net.WebException,Microsoft.PowerShell.Commands.InvokeWebRequestCommand\r\n \r\n";
    let output = make_output(1, "", clixml);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout, "");
    assert_eq!(result.stderr, expected);
    assert_eq!(result.status, STATUS_ERROR);

    // Progress records alone are not a warning, and ordinary stderr is kept.
    let progress_only = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN><MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\"><AV>Preparing modules for first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>";
    let output = make_output(0, "ok", progress_only);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stdout, "ok");
    assert_eq!(result.stderr, "");
    assert_eq!(result.status, STATUS_SUCCESS);

    let output = make_output(0, "ok", "some warning");
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "some warning");
    assert_eq!(result.status, STATUS_WARNING);
}

// Ordinary stderr written next to the CLIXML document is not part of it and
// must survive decoding, whether it lands before or after the `<Objs>` element.
#[test]
fn test_clixml_keeps_ordinary_stderr_around_the_document() {
    let progress = "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><MS><I64 N=\"SourceId\">1</I64></MS></Obj></Objs>";
    for stderr in [
        format!("#< CLIXML\r\n{progress}diagnostic\r\n"),
        format!("#< CLIXML\r\n{progress}\r\ndiagnostic\r\n"),
        format!("#< CLIXML\r\ndiagnostic\r\n{progress}"),
    ] {
        let output = make_output(0, "ok", &stderr);
        let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
        assert_eq!(result.stderr, "diagnostic\r\n");
        assert_eq!(result.status, STATUS_WARNING);
    }

    // An incomplete document is reported as captured.
    let truncated = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">cut";
    let output = make_output(1, "", truncated);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, truncated);
}

#[test]
fn test_clixml_lowercase_warning_stream() {
    let stderr =
        "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"warning\">careful_x000D__x000A_</S></Objs>";
    let output = make_output(0, "ok", stderr);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "careful\r\n");
    assert_eq!(result.status, STATUS_WARNING);
}

// CLIXML escapes are UTF-16 code units, so one character can take two.
#[test]
fn test_clixml_surrogate_pair_escapes() {
    let stderr = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">_xD83D__xDE00_ _xD83D_ _xDE00__x0041_</S></Objs>";
    let output = make_output(1, "", stderr);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "\u{1F600} _xD83D_ _xDE00_A");
}

// Every nested `powershell -Enc` emits its own header and document, with no
// newline between `</Objs>` and the next header.
#[test]
fn test_clixml_multiple_documents() {
    let doc = |text: &str| {
        format!(
            "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">{text}_x000D__x000A_</S></Objs>"
        )
    };
    let stderr = [doc("one"), doc("two"), doc("three")].concat();
    for (prefix, suffix) in [("", ""), ("plain-before\r\n", "plain-after")] {
        let output = make_output(1, "", &format!("{prefix}{stderr}{suffix}"));
        let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
        assert_eq!(
            result.stderr,
            format!("{prefix}one\r\ntwo\r\nthree\r\n{suffix}")
        );
    }

    // A truncated last document is kept as captured.
    let cut = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">cut";
    let output = make_output(1, "", &format!("{}{cut}", doc("one")));
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, format!("one\r\n{cut}"));
}

#[test]
fn test_clixml_self_closing_record() {
    let stderr = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\" /><S S=\"verbose\">secret</S><S S=\"Error\">real</S></Objs>";
    let output = make_output(1, "", stderr);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "real");
}

#[test]
fn test_clixml_stream_attribute_name_is_exact() {
    let stderr = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S N=\"x\" XS=\"error\">no</S><S N=\"a s='error'\">no</S><S N=\"y\" S = 'Error'>yes</S></Objs>";
    let output = make_output(1, "", stderr);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "yes");
}

// Only the error and warning streams are reported as stderr.
#[test]
fn test_clixml_verbose_debug_information_are_not_reported() {
    let stderr = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"verbose\">v</S><S S=\"debug\">d</S><S S=\"information\">i</S></Objs>";
    let output = make_output(0, "ok", stderr);
    let result = manage_result(output, false, EXECUTOR_POWERSHELL).unwrap();
    assert_eq!(result.stderr, "");
    assert_eq!(result.status, STATUS_SUCCESS);
}

#[test]
fn test_clixml_is_only_decoded_for_powershell() {
    let stderr = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">boom</S></Objs>";
    for executor in [EXECUTOR_BASH, EXECUTOR_SH, EXECUTOR_CMD] {
        let output = make_output(1, "", stderr);
        let result = manage_result(output, false, executor).unwrap();
        assert_eq!(result.stderr, stderr);
    }
    #[cfg(windows)]
    let powershells = [EXECUTOR_POWERSHELL, EXECUTOR_PWSH];
    #[cfg(unix)]
    let powershells = [EXECUTOR_POWERSHELL];
    for executor in powershells {
        let output = make_output(1, "", stderr);
        let result = manage_result(output, false, executor).unwrap();
        assert_eq!(result.stderr, "boom");
    }
}
