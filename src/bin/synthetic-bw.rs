//! Disposable, offline CLI fixture. Never included in production packages.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    time::Duration,
};
fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|s| s != "--nointeraction")
        .collect();
    if args.first().map(String::as_str) == Some("--fixture-leak") {
        eprintln!("SYNTHETIC_MASTER_AND_TOKEN");
        std::process::exit(1);
    }
    if args.first().map(String::as_str) == Some("--fixture-wait") {
        fs::write(&args[1], std::process::id().to_string()).unwrap();
        eprint!("Two-step login code:");
        io::stderr().flush().unwrap();
        let mut line = String::new();
        io::stdin().read_line(&mut line).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    for secret in [
        "SYNTHETIC_MASTER_PASSWORD",
        "SYNTHETIC_API_KEY",
        "SYNTHETIC_SESSION",
        "synthetic@example.test",
        "SYNTHETIC_MASTER",
        "111111",
        "222222",
    ] {
        assert!(!args.iter().any(|a| a == secret));
    }
    assert!(std::env::var_os("HTTP_PROXY").is_none());
    assert!(std::env::var_os("NODE_TLS_REJECT_UNAUTHORIZED").is_none());
    let parent = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    let store =
        PathBuf::from(std::env::var_os("BITWARDENCLI_APPDATA_DIR").unwrap()).join("data.json");
    let mut data: Value = fs::read(&store)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    let server = parent.join("synthetic-server.json");
    let mut items: Value = fs::read(&server)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    if parent.join("read-delay").exists() && args.first().map(String::as_str) == Some("sync") {
        fs::write(parent.join("read-started"), "started").unwrap();
        std::thread::sleep(Duration::from_secs(5));
    }
    match args.first().map(String::as_str).unwrap_or("") {
        "config" => {
            assert_eq!(args[1], "server");
            data["serverUrl"] = json!(args[2]);
            println!("{}", args[2]);
        }
        "login" if args.get(1).map(String::as_str) == Some("--apikey") => {
            assert_eq!(
                std::env::var("BW_CLIENTSECRET").unwrap(),
                "SYNTHETIC_API_KEY"
            );
            data["accessToken"] = json!("SYNTHETIC_AUTH_TOKEN");
            println!("logged in");
        }
        "unlock" => {
            assert_eq!(
                std::env::var("TURAN_BW_PASSWORD").unwrap(),
                "SYNTHETIC_MASTER_PASSWORD"
            );
            data["encryptedVault"] = json!("synthetic-encrypted-state");
            println!("SYNTHETIC_SESSION");
        }
        "login" => {
            assert_eq!(
                std::env::var("TURAN_BW_PASSWORD").unwrap(),
                "SYNTHETIC_MASTER"
            );
            assert!(std::env::var_os("BW_NOINTERACTION").is_none());
            assert!(std::env::var_os("BW_CLIENTSECRET").is_none());
            let stdin = io::stdin();
            let mut stdin = stdin.lock();
            let mut answer = String::new();
            for (prompt, expected) in [
                (
                    "\x1b[?25l\x1b[36m?\x1b[0m Email address:",
                    "synthetic@example.test",
                ),
                ("Two-step login code:", "111111"),
                (
                    "New device verification required. Enter OTP sent to login email:",
                    "222222",
                ),
            ] {
                eprint!("{prompt}");
                io::stderr().flush().unwrap();
                answer.clear();
                stdin.read_line(&mut answer).unwrap();
                assert_eq!(answer.trim(), expected);
            }
            data["accessToken"] = json!("SYNTHETIC_EMAIL_AUTH_TOKEN");
            println!("SYNTHETIC_EMAIL_SESSION");
        }
        _ => {
            let session = std::env::var("BW_SESSION").unwrap();
            assert!(matches!(
                session.as_str(),
                "SYNTHETIC_SESSION" | "SYNTHETIC_EMAIL_SESSION"
            ));
            assert!(std::env::var_os("BW_CLIENTSECRET").is_none());
            assert!(std::env::var_os("TURAN_BW_PASSWORD").is_none());
            if session == "SYNTHETIC_EMAIL_SESSION" {
                assert_eq!(data["serverUrl"], "https://vault.bitwarden.eu");
            }
            match args[0].as_str() {
                "sync" => {}
                "list" if args[1] == "items" => println!(
                    "{}",
                    serde_json::to_string(&items.as_object().unwrap().values().collect::<Vec<_>>())
                        .unwrap()
                ),
                "list" => println!("[]"),
                "get" if args[1] == "item" => println!("{}", items[&args[2]]),
                "get" => println!("{}", json!({"type":1})),
                "create" | "edit" => {
                    let mut input = String::new();
                    io::stdin().read_to_string(&mut input).unwrap();
                    let mut value: Value =
                        serde_json::from_slice(&STANDARD.decode(input.trim()).unwrap()).unwrap();
                    let id = if args[0] == "edit" {
                        args[2].as_str()
                    } else {
                        "22345678-1234-1234-1234-123456789012"
                    };
                    value["id"] = json!(id);
                    value["revisionDate"] = json!("rev2");
                    items[id] = value.clone();
                    println!("{value}");
                }
                "delete" => {
                    items.as_object_mut().unwrap().remove(&args[2]);
                }
                _ => std::process::exit(2),
            }
        }
    }
    fs::write(store, serde_json::to_vec(&data).unwrap()).unwrap();
    if server.exists() {
        fs::write(server, serde_json::to_vec(&items).unwrap()).unwrap();
    }
}
