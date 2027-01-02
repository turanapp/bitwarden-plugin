//! Offline encrypted protocol fixture, compiled only for integration tests.
use crate::{
    crypto,
    http::{Reply, Transport},
    security::*,
};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
pub const ID: &str = "12345678-1234-1234-1234-123456789012";
pub const NEW_ID: &str = "22345678-1234-1234-1234-123456789012";
pub struct Fixture {
    root: PathBuf,
}
impl Fixture {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
}
fn profile() -> Value {
    json!({"id":"synthetic","email":"synthetic@example.test","organizations":[],"securityStamp":"synthetic-stamp"})
}
fn encrypted_item(key: &[u8]) -> Result<Value> {
    Ok(
        json!({"id":ID,"type":1,"revisionDate":"revision-one","name":crypto::encrypt(b"Synthetic Login",key)?,"favorite":true,"login":{"username":crypto::encrypt(b"synthetic-user",key)?,"password":crypto::encrypt(b"SYNTHETIC_VAULT_PASSWORD",key)?,"uris":[{"uri":crypto::encrypt(b"https://example.test",key)?,"match":1}]},"notes":crypto::encrypt(b"preserved note",key)?,"fields":[{"name":crypto::encrypt(b"hidden",key)?,"value":crypto::encrypt(b"hidden value",key)?,"type":1}]}),
    )
}
impl Transport for Fixture {
    fn send(
        &mut self,
        method: &str,
        url: &str,
        bearer: Option<&str>,
        _: &str,
        body: &[u8],
        device: &str,
    ) -> Result<Reply> {
        let parsed = url::Url::parse(url).map_err(|_| "Fixture URL.")?;
        if !matches!(
            parsed.host_str(),
            Some(
                "identity.bitwarden.com"
                    | "identity.bitwarden.eu"
                    | "api.bitwarden.com"
                    | "api.bitwarden.eu"
            )
        ) {
            return Err("Unexpected fixture endpoint.");
        }
        let path = parsed.path();
        let key = vec![42; 64];
        let kdf = json!({"kdf":0,"kdfIterations":5000});
        let (status, data) = if path == "/accounts/prelogin/password" {
            (
                200,
                json!({"kdfSettings":{"kdfType":0,"iterations":5000},"salt":"synthetic@example.test"}),
            )
        } else if path == "/accounts/prelogin" {
            (200, kdf)
        } else if path == "/connect/token" {
            let form: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(body).into_owned().collect();
            if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
                (
                    200,
                    json!({"access_token":"SYNTHETIC_AUTH_TOKEN","refresh_token":"SYNTHETIC_REFRESH_TOKEN","expires_in":3600}),
                )
            } else {
                if device.is_empty() {
                    return Err("Device identifier missing.");
                }
                if form.get("grant_type").map(String::as_str) == Some("password") {
                    let master =
                        crypto::master("SYNTHETIC_MASTER", "synthetic@example.test", &kdf)?;
                    if form.get("password").map(String::as_str)
                        != Some(crypto::password_hash(&master, "SYNTHETIC_MASTER").as_str())
                    {
                        return Err("Fixture password hash mismatch.");
                    }
                    if form.get("twoFactorProvider").map(String::as_str) == Some("5")
                        && form.get("twoFactorToken").map(String::as_str)
                            != Some("SYNTHETIC_REMEMBER_TOKEN")
                    {
                        (400, json!({"twoFactorProviders2":{"0":null}}))
                    } else if form.get("twoFactorToken").map(String::as_str) != Some("111111")
                        && form.get("twoFactorToken").map(String::as_str)
                            != Some("SYNTHETIC_REMEMBER_TOKEN")
                    {
                        (
                            400,
                            json!({"twoFactorProviders2":{"0":null,"1":null,"3":null}}),
                        )
                    } else if form.get("newDeviceOtp").map(String::as_str) != Some("222222")
                        && form.get("twoFactorProvider").map(String::as_str) != Some("5")
                    {
                        (
                            400,
                            json!({"errorModel":{"message":"new device verification required"}}),
                        )
                    } else {
                        (
                            200,
                            json!({"access_token":"SYNTHETIC_AUTH_TOKEN","refresh_token":"SYNTHETIC_REFRESH_TOKEN","expires_in":3600,"key":crypto::encrypt(&key,&crypto::stretch(&master)?)?,"twoFactorToken":if form.get("twoFactorRemember").map(String::as_str)==Some("1"){Some("SYNTHETIC_REMEMBER_TOKEN")}else{None}}),
                        )
                    }
                } else {
                    return Err("Fixture expects password login.");
                }
            }
        } else if path == "/two-factor/send-email-login" {
            (200, json!({}))
        } else {
            if bearer != Some("SYNTHETIC_AUTH_TOKEN") {
                return Err("Fixture bearer mismatch.");
            }
            let file = self.root.join("server.json");
            let mut entries: Value = if file.exists() {
                serde_json::from_slice(&fs::read(&file).map_err(|_| "Fixture read.")?)
                    .map_err(|_| "Fixture state.")?
            } else {
                json!({ID:encrypted_item(&key)?})
            };
            if self.root.join("read-delay").exists() {
                fs::write(self.root.join("read-started"), b"started")
                    .map_err(|_| "Fixture marker.")?;
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            if path == "/sync" {
                (
                    200,
                    json!({"profile":profile(),"ciphers":entries.as_object().unwrap().values().cloned().collect::<Vec<_>>(),"folders":[]}),
                )
            } else if path == "/accounts/profile" {
                let mut p = profile();
                p["key"] = json!(crypto::encrypt(
                    &key,
                    &crypto::stretch(&crypto::master(
                        "SYNTHETIC_MASTER",
                        "synthetic@example.test",
                        &kdf
                    )?)?
                )?);
                (200, p)
            } else if path.starts_with("/ciphers") {
                let id = path
                    .strip_prefix("/ciphers/")
                    .unwrap_or(NEW_ID)
                    .split('/')
                    .next()
                    .unwrap();
                if method == "GET" {
                    (200, entries[id].clone())
                } else {
                    if path.ends_with("/delete") {
                        entries.as_object_mut().unwrap().remove(id);
                    } else {
                        let mut value: Value =
                            serde_json::from_slice(body).map_err(|_| "Fixture mutation.")?;
                        value["id"] = json!(id);
                        value["revisionDate"] = json!("revision-two");
                        entries[id] = value;
                    }
                    fs::write(file, serde_json::to_vec(&entries).unwrap())
                        .map_err(|_| "Fixture write.")?;
                    (200, entries[id].clone())
                }
            } else {
                return Err("Unexpected fixture request.");
            }
        };
        Ok(Reply {
            status,
            data: SecretJson(data),
        })
    }
}
