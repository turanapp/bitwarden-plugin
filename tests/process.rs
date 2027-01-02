#![cfg(feature = "synthetic-fixtures")]
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("turan-bitwarden");
    fs::copy(env!("CARGO_BIN_EXE_turan-bitwarden"), &bin).unwrap();
    (d, bin)
}
#[test]
fn interactive_native_api_login_copy_and_restore_are_disk_free() {
    let (root, bin) = fixture();
    let data = root.path().join("data");
    let request = json!({"type":"submit","action_id":"unlock","preferences":{"remember_email":true},"device":json!({"id":"12345678-1234-4234-8234-123456789012"}).to_string(),"values":{"server":"https://vault.bitwarden.eu","email":"synthetic@example.test","password":"SYNTHETIC_MASTER","method":"0","remember_device":true}});
    let mut child = Command::new(&bin)
        .arg("--synthetic-api-fixture")
        .env_clear()
        .env("TURAN_PLUGIN_DATA_DIR", &data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{request}").unwrap();
    input.flush().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for (kind, code) in [("two_factor", "111111"), ("device_verification", "222222")] {
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"turan_auth_challenge":kind})
        );
        writeln!(input, "{}", json!({"code":code})).unwrap();
        input.flush().unwrap();
    }
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let result: Value = serde_json::from_str(&line).unwrap();
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(result["response"]["type"], "search");
    assert_eq!(result["device_token"], "SYNTHETIC_REMEMBER_TOKEN");
    assert!(
        !result["response"]
            .to_string()
            .contains("SYNTHETIC_VAULT_PASSWORD")
    );
    let state = result["session"]["data"].as_str().unwrap();
    assert!(!state.contains("SYNTHETIC_MASTER"));
    let copy = json!({"type":"secure_copy","action_id":"password:12345678-1234-1234-1234-123456789012","preferences":{},"session":state});
    let mut child = Command::new(&bin)
        .arg("--synthetic-api-fixture")
        .env_clear()
        .env("TURAN_PLUGIN_DATA_DIR", &data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{copy}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["response"]["text"], "SYNTHETIC_VAULT_PASSWORD");
    assert_eq!(
        value["session"]["expires_at"],
        result["session"]["expires_at"]
    );
    let files = fs::read_dir(&data)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(files, vec!["remembered-email.json"]);
}
#[test]
fn remembered_device_skips_code_and_has_no_master_password_cache() {
    let (root, bin) = fixture();
    let request = json!({"type":"submit","action_id":"unlock","preferences":{"remember_email":false},"device":json!({"id":"12345678-1234-4234-8234-123456789012","token":"SYNTHETIC_REMEMBER_TOKEN"}).to_string(),"values":{"email":"synthetic@example.test","password":"SYNTHETIC_MASTER","method":"0","remember_device":false}});
    let mut child = Command::new(&bin)
        .arg("--synthetic-api-fixture")
        .env_clear()
        .env("TURAN_PLUGIN_DATA_DIR", root.path().join("data"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(response["response"]["type"], "search");
    assert!(!response.to_string().contains("SYNTHETIC_MASTER"));
}
#[test]
fn malformed_input_and_locked_copy_fail_without_diagnostics() {
    let (root, bin) = fixture();
    for input in [
        "invalid\n".to_owned(),
        format!(
            "{}\n",
            json!({"type":"secure_copy","action_id":"password:12345678-1234-1234-1234-123456789012"})
        ),
    ] {
        let mut child = Command::new(&bin)
            .env_clear()
            .env("TURAN_PLUGIN_DATA_DIR", root.path().join("data"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }
}
