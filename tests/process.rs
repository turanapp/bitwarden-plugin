#![cfg(feature = "synthetic-fixtures")]
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use turan_bitwarden::{cli::execute, security::*};
use zeroize::Zeroizing;
fn fixture() -> Vec<PathBuf> {
    vec![PathBuf::from(env!("CARGO_BIN_EXE_synthetic-bw"))]
}
#[test]
fn interactive_email_mfa_and_device_code_use_one_native_cli_process() {
    let d = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut env = SecretEnv::default();
    env.insert(
        "BITWARDENCLI_APPDATA_DIR".into(),
        d.path().to_string_lossy().to_string(),
    );
    env.insert("TURAN_BW_PASSWORD".into(), "SYNTHETIC_MASTER".into());
    env.insert("BW_NOINTERACTION".into(), "true".into());
    env.insert("BW_SESSION".into(), "foreign".into());
    let mut seen = Vec::new();
    let out = execute(
        &fixture(),
        &[
            "login",
            "--passwordenv",
            "TURAN_BW_PASSWORD",
            "--method",
            "0",
            "--raw",
        ],
        &env,
        None,
        Some("synthetic@example.test"),
        &mut |kind| {
            seen.push(kind.to_owned());
            Ok(Zeroizing::new(
                if kind == "two_factor" {
                    "111111"
                } else {
                    "222222"
                }
                .into(),
            ))
        },
    )
    .unwrap();
    assert_eq!(out.as_str(), "SYNTHETIC_EMAIL_SESSION");
    assert_eq!(seen, vec!["two_factor", "device_verification"]);
}
#[test]
fn cancelled_verification_terminates_and_reaps_native_cli() {
    let d = tempfile::tempdir().unwrap();
    let pidfile = d.path().join("pid");
    assert!(
        execute(
            &fixture(),
            &["--fixture-wait", pidfile.to_str().unwrap()],
            &SecretEnv::default(),
            None,
            Some("synthetic@example.test"),
            &mut |_| Err("Cancelled.")
        )
        .is_err()
    );
    let pid: libc::pid_t = fs::read_to_string(pidfile).unwrap().parse().unwrap();
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}
#[test]
fn cli_errors_do_not_forward_secret_diagnostics() {
    let e = execute(
        &fixture(),
        &["--fixture-leak"],
        &SecretEnv::default(),
        None,
        Some("synthetic@example.test"),
        &mut |_| Err("Unexpected challenge."),
    )
    .err()
    .unwrap();
    assert!(!e.contains("SYNTHETIC_MASTER_AND_TOKEN"));
}
#[test]
fn native_plugin_handles_discovery_and_setup_without_python_or_cli() {
    for request in [
        json!({"type":"query","preferences":{}}),
        json!({"type":"view","view_id":"vault","preferences":{"remember_email":false}}),
    ] {
        let d = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_turan-bitwarden"))
            .env_clear()
            .env("TURAN_PLUGIN_DATA_DIR", d.path())
            .env("PATH", "/no-programs")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(format!("{request}\n").as_bytes())
            .unwrap();
        let out = c.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(v["session"].is_null());
        assert!(!v["response"].is_null());
    }
}

#[test]
fn unencrypted_and_missing_scratch_are_rejected_before_cli_execution() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    for marker in ["0", "1"] {
        let request = json!({"type":"submit","action_id":"unlock","preferences":{"remember_email":false,"bw_path":fixture()[0]},"values":{"email":"synthetic@example.test","password":"SYNTHETIC_MASTER"}});
        let mut c = Command::new(env!("CARGO_BIN_EXE_turan-bitwarden"))
            .env_clear()
            .env("TURAN_PLUGIN_DATA_DIR", root.path())
            .env("TURAN_PLUGIN_TEMP_DIR", root.path())
            .env("TURAN_PLUGIN_ENCRYPTED_TEMP", marker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(format!("{request}\n").as_bytes())
            .unwrap();
        let output = c.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(response["session"].is_null());
        assert!(
            response["response"]["message"]
                .as_str()
                .unwrap()
                .contains("storage")
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }
}

#[test]
fn saved_native_number_preference_returns_a_login_form_instead_of_exiting() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let request = json!({"type":"view","view_id":"vault","preferences":{"timeout_minutes":60.0,"remember_email":false,"bw_path":fixture()[0]}});
    let mut child = Command::new(env!("CARGO_BIN_EXE_turan-bitwarden"))
        .env_clear()
        .env("TURAN_PLUGIN_DATA_DIR", root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{request}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["response"]["type"], "form");
    assert_eq!(response["response"]["action_id"], "unlock");
    assert!(response["session"].is_null());
}

fn setup_request(request: &Value, root: &std::path::Path) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_turan-bitwarden"))
        .env_clear()
        .env("TURAN_PLUGIN_DATA_DIR", root)
        .env("PATH", "/no-programs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{request}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn missing_cli_is_an_actionable_screen_and_retry_recovers_after_install() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let bw = root.path().join("bw");
    let request = json!({"type":"view","view_id":"vault","preferences":{"bw_path":bw,"remember_email":false},"values":{"password":"SYNTHETIC_MASTER"},"session":"SYNTHETIC_OLD_SESSION"});
    let response = setup_request(&request, root.path());
    assert_eq!(response["response"]["title"], "Install Bitwarden CLI");
    assert!(response["session"].is_null());
    assert_eq!(
        response["response"]["actions"][0]["action"]["url"],
        "https://bitwarden.com/help/cli/"
    );
    assert_eq!(
        response["response"]["actions"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["action"]["view_id"],
        "vault"
    );
    assert!(!response.to_string().contains("SYNTHETIC"));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    fs::copy(&fixture()[0], &bw).unwrap();
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o700)).unwrap();
    let retry = json!({"type":"view","view_id":"vault","preferences":{"bw_path":bw,"remember_email":false}});
    let response = setup_request(&retry, root.path());
    assert_eq!(response["response"]["type"], "form");
    assert_eq!(response["response"]["action_id"], "unlock");
    assert!(response["session"].is_null());
}
#[test]
fn missing_node_and_unsafe_cli_are_explained_without_executing_the_cli() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let bw = root.path().join("bw");
    fs::write(
        &bw,
        "#!/usr/bin/env node\nthrow new Error('Must not execute');\n",
    )
    .unwrap();
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o700)).unwrap();
    let request = json!({"type":"view","view_id":"vault","preferences":{"bw_path":bw,"node_path":root.path().join("missing-node"),"remember_email":false}});
    let response = setup_request(&request, root.path());
    assert_eq!(response["response"]["title"], "Node.js is required");
    assert!(response["session"].is_null());
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o777)).unwrap();
    let response = setup_request(&request, root.path());
    assert_eq!(
        response["response"]["title"],
        "Check Bitwarden CLI configuration"
    );
    assert!(response["session"].is_null());
}
