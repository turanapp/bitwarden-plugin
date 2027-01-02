use crate::{
    crypto,
    http::{self, Transport},
    security::*,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub struct Vault<'a> {
    pub p: &'a Value,
    pub server: String,
    pub client: String,
    pub mode: String,
    pub email: String,
    pub group: String,
    pub minutes: u64,
    pub account: String,
    pub session: Option<Zeroizing<String>>,
    pub created: u64,
    pub expires: u64,
    pub identity_root: PathBuf,
    pub transport: Box<dyn Transport>,
    pub state: SecretJson,
    pub device: SecretJson,
    pub device_token: Option<Zeroizing<String>>,
    pub device_token_rejected: bool,
}
impl<'a> Vault<'a> {
    pub fn new(p: &'a Value) -> Result<Self> {
        let minutes = p
            .get("timeout_minutes")
            .map(|v| {
                let n = v.as_f64().ok_or("Lock timeout must be a number.")?;
                if !n.is_finite() || n.fract() != 0.0 || !(1.0..=43200.0).contains(&n) {
                    return Err("Lock timeout must be an integer between 1 and 43200 minutes.");
                }
                Ok(n as u64)
            })
            .transpose()?
            .unwrap_or(60);
        let server = server_url(
            p.get("server_url")
                .and_then(Value::as_str)
                .unwrap_or("https://vault.bitwarden.com"),
        )?;
        let client = text(p, "client_id").trim().to_owned();
        let mode = p
            .get("auth_mode")
            .and_then(Value::as_str)
            .unwrap_or(if client.is_empty() { "password" } else { "api" })
            .to_owned();
        if !matches!(mode.as_str(), "password" | "api") {
            return Err("Choose a supported sign-in method.");
        }
        let identity_root = std::env::current_exe()
            .map_err(|_| "Cannot identify plugin installation.")?
            .parent()
            .ok_or("Cannot identify plugin installation.")?
            .to_path_buf();
        let mut v = Self {
            p,
            server,
            client,
            mode,
            email: String::new(),
            group: "all".into(),
            minutes,
            account: String::new(),
            session: None,
            created: 0,
            expires: 0,
            identity_root,
            transport: Box::new(http::Http::default()),
            state: SecretJson(json!({})),
            device: SecretJson(json!({})),
            device_token: None,
            device_token_rejected: false,
        };
        v.account = v.account_identity(if v.mode == "api" { &v.client } else { "" });
        Ok(v)
    }
    pub fn account_identity(&self, account: &str) -> String {
        format!(
            "{:x}",
            Sha256::digest(
                format!(
                    "{}\0{}\0{}\0{}",
                    self.identity_root.display(),
                    self.server,
                    self.mode,
                    account
                )
                .as_bytes()
            )
        )
    }
    pub fn prepare(&mut self, incoming: Option<&str>) -> Result<()> {
        if let Some(raw) = incoming {
            if raw.len() > MAX_STATE {
                return Err("Secure session is too large.");
            }
            let state =
                SecretJson(serde_json::from_str(raw).map_err(|_| "Invalid vault session.")?);
            self.restore(&state, now())?;
        }
        Ok(())
    }
    pub fn restore(&mut self, state: &Value, at: u64) -> Result<()> {
        let candidate = text(state, "server_url");
        if !crate::screens::server_choices(self.p)?
            .iter()
            .any(|c| text(c, "value") == candidate)
        {
            return Err("Vault server changed. Sign in again.");
        }
        // API-key mode is bound to the configured server as well as its client ID.
        if self.mode == "api" && self.server != candidate {
            return Err("Vault server changed. Sign in again.");
        }
        self.server = candidate.into();
        self.email = text(state, "login_email").into();
        self.group = text(state, "group").into();
        self.account = self.account_identity(if self.mode == "api" {
            &self.client
        } else {
            &self.email
        });
        let created = state["created"]
            .as_u64()
            .ok_or("Invalid session deadline.")?;
        let expires = state["expires"]
            .as_u64()
            .ok_or("Invalid session deadline.")?
            .min(created.saturating_add(self.minutes * 60));
        if text(state, "account") != self.account || at >= expires || at < created {
            return Err("Vault session expired or account changed.");
        }
        if state["version"] != 1
            || !http::valid_token(text(&state["data"], "access"))
            || crypto::decode(text(&state["data"], "key"))?.len() != 64
        {
            return Err("Invalid vault session. Sign in again.");
        }
        self.state = SecretJson(state["data"].clone());
        self.session = Some(Zeroizing::new("direct-v1".into()));
        self.created = created;
        self.expires = expires;
        Ok(())
    }
    pub fn outgoing(&mut self) -> Result<Option<SecretJson>> {
        if self.session.is_none() {
            return Ok(None);
        }
        self.check()?;
        let state = SecretJson(
            json!({"version":1,"server_url":self.server,"login_email":self.email,"group":self.group,"account":self.account,"created":self.created,"expires":self.expires,"data":self.state.0}),
        );
        let b = bytes(&state)?;
        if b.len() > MAX_STATE {
            return Err("Secure session is too large.");
        }
        Ok(Some(SecretJson(
            json!({"data":std::str::from_utf8(&b).map_err(|_|"Invalid session.")?,"ttl_seconds":self.expires-now(),"expires_at":self.expires}),
        )))
    }
    pub fn lock(&mut self) {
        self.session = None;
        self.state = SecretJson(json!({}));
        self.device_token = None;
    }
    fn check(&self) -> Result<()> {
        if self.session.is_none() || now() >= self.expires {
            return Err("Vault is locked or expired.");
        }
        Ok(())
    }
    fn call(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        auth: bool,
    ) -> Result<SecretJson> {
        if auth {
            self.check()?;
            self.refresh()?;
        }
        let (_, api) = http::endpoints(&self.server)?;
        let raw = body
            .map(bytes)
            .transpose()?
            .unwrap_or_else(|| Zeroizing::new(Vec::new()));
        let device = text(&self.state, "device");
        let reply = self.transport.send(
            method,
            &format!("{api}{path}"),
            if auth {
                Some(text(&self.state, "access"))
            } else {
                None
            },
            "application/json",
            &raw,
            device,
        )?;
        if auth {
            self.check()?;
        }
        http::accepted(reply)
    }
    fn token(&mut self, body: &Value) -> Result<http::Reply> {
        let (identity, _) = http::endpoints(&self.server)?;
        let raw = http::form(body)?;
        self.transport.send(
            "POST",
            &format!("{identity}/connect/token"),
            None,
            "application/x-www-form-urlencoded",
            raw.as_bytes(),
            text(&self.device, "id"),
        )
    }
    fn refresh(&mut self) -> Result<()> {
        if self.state["access_expires"].as_u64().unwrap_or(0) > now() + 30 {
            return Ok(());
        }
        let refresh = text(&self.state, "refresh");
        if !http::valid_token(refresh) {
            return Err("Bitwarden session expired. Sign in again.");
        }
        let client_id = if self.mode == "api" {
            self.client.as_str()
        } else {
            "desktop"
        };
        let body = SecretJson(
            json!({"grant_type":"refresh_token","refresh_token":refresh,"client_id":client_id}),
        );
        let response = http::accepted(self.token(&body)?)?;
        self.set_tokens(&response)?;
        self.check()
    }
    fn set_tokens(&mut self, response: &Value) -> Result<()> {
        let access = text(response, "access_token");
        let ttl = response["expires_in"]
            .as_u64()
            .ok_or("Invalid token expiry.")?;
        if !http::valid_token(access) || ttl == 0 || ttl > 86400 {
            return Err("Invalid authentication response.");
        }
        wipe(&mut self.state["access"]);
        self.state["access"] = json!(access);
        self.state["access_expires"] = json!(now() + ttl);
        let refresh = text(response, "refresh_token");
        if !refresh.is_empty() {
            if !http::valid_token(refresh) {
                return Err("Invalid refresh token.");
            }
            wipe(&mut self.state["refresh"]);
            self.state["refresh"] = json!(refresh);
        }
        Ok(())
    }
    pub fn sync_check(&mut self) -> Result<()> {
        if self.session.is_none() {
            return Ok(());
        }
        let sync = self.call("GET", "/sync?excludeDomains=true", None, true)?;
        self.require_personal_profile(&sync["profile"])?;
        if !sync["ciphers"].is_array() || !sync["folders"].is_array() {
            return Err("Invalid vault sync response.");
        }
        self.state["sync"] = sync.0.clone();
        Ok(())
    }
    pub fn require_personal_profile(&self, profile: &Value) -> Result<()> {
        if !profile["organizations"]
            .as_array()
            .is_some_and(|a| a.is_empty())
            || truth(profile, "usesKeyConnector")
            || truth(profile, "forcePasswordReset")
        {
            return Err(
                "Organization policies or key-connector accounts are not supported. Use the official client.",
            );
        }
        if let Some(stamp) = self.state.get("security_stamp").and_then(Value::as_str) {
            if text(profile, "securityStamp") != stamp {
                return Err("Account security changed. Sign in again.");
            }
        }
        if !self.email.is_empty() && text(profile, "email").trim().to_lowercase() != self.email {
            return Err("Bitwarden account changed. Vault locked.");
        }
        if let Some(wrapped) = self.state.get("wrapped_key").and_then(Value::as_str) {
            if !text(profile, "key").is_empty() && text(profile, "key") != wrapped {
                return Err("Vault encryption key changed. Sign in again.");
            }
        }
        Ok(())
    }
    fn prelogin(&mut self) -> Result<SecretJson> {
        let (identity, _) = http::endpoints(&self.server)?;
        let body = bytes(&json!({"email":self.email}))?;
        let mut reply = self.transport.send(
            "POST",
            &format!("{identity}/accounts/prelogin/password"),
            None,
            "application/json",
            &body,
            text(&self.device, "id"),
        )?;
        if matches!(reply.status, 404 | 405) {
            reply = self.transport.send(
                "POST",
                &format!("{identity}/accounts/prelogin"),
                None,
                "application/json",
                &body,
                text(&self.device, "id"),
            )?;
        }
        let response = http::accepted(reply)?;
        if let Some(kdf) = response.get("kdfSettings") {
            return Ok(SecretJson(
                json!({"kdf":kdf["kdfType"],"kdfIterations":kdf["iterations"],"kdfMemory":kdf["memory"],"kdfParallelism":kdf["parallelism"],"salt":response["salt"]}),
            ));
        }
        Ok(response)
    }
    pub fn unlock(&mut self, values: &Value) -> Result<()> {
        let password = text(values, "password");
        if password.is_empty() || password.len() > 16384 || password.contains('\0') {
            return Err("Enter your master password.");
        }
        let email = text(values, "email").trim().to_lowercase();
        if self.mode == "password" {
            let server = values
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or(&self.server);
            if !crate::screens::server_choices(self.p)?
                .iter()
                .any(|c| text(c, "value") == server)
            {
                return Err("Choose a configured server.");
            }
            self.server = server.into();
            if !email.contains('@')
                || email.len() > 254
                || email.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err("Enter a valid Bitwarden email address.");
            }
            self.email = email;
            if identifier(text(&self.device, "id")).is_err() {
                return Err(
                    "This integration needs the updated Turan host for secure device credentials.",
                );
            }
        } else {
            if self.client.is_empty() || text(self.p, "client_secret").is_empty() {
                return Err("Configure personal API credentials in Settings.");
            }
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).map_err(|_| "Secure random source unavailable.")?;
            id[6] = (id[6] & 0x0f) | 0x40;
            id[8] = (id[8] & 0x3f) | 0x80;
            let hex = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
            self.device = SecretJson(
                json!({"id":format!("{}-{}-{}-{}-{}",&hex[..8],&hex[8..12],&hex[12..16],&hex[16..20],&hex[20..])}),
            );
        }
        self.lock();
        self.state = SecretJson(json!({"device":text(&self.device,"id")}));
        let (master, response) = if self.mode == "password" {
            let pre = self.prelogin()?;
            let master = crypto::master(password, &self.email, &pre)?;
            let hash = crypto::password_hash(&master, password);
            let mut body = SecretJson(
                json!({"grant_type":"password","scope":"api offline_access","client_id":"desktop","username":self.email,"password":hash.as_str(),"deviceType":"7","deviceIdentifier":text(&self.device,"id"),"deviceName":"Turan for macOS","twoFactorRemember":if values["remember_device"]==true{"1"}else{"0"}}),
            );
            let mut remembered = !text(&self.device, "token").is_empty();
            if remembered {
                body["twoFactorProvider"] = json!("5");
                body["twoFactorToken"] = json!(text(&self.device, "token"));
            }
            let method = values.get("method").and_then(Value::as_str).unwrap_or("0");
            if !matches!(method, "0" | "1" | "3") {
                return Err("Choose a supported two-step method.");
            }
            let mut used_mfa = false;
            let mut used_device = false;
            let response = loop {
                let reply = self.token(&body)?;
                if reply.status == 200 {
                    break reply.data;
                }
                if reply.status == 429 {
                    return Err("Too many sign-in attempts. Please wait before retrying.");
                }
                if reply.status != 400 {
                    return Err("Unable to sign in securely. Check your connection and server.");
                }
                if remembered {
                    self.device_token_rejected = true;
                    let mut output = std::io::stdout().lock();
                    writeln!(output, "{}", json!({"turan_device_token_rejected":true}))
                        .and_then(|_| output.flush())
                        .map_err(|_| "Device credential cleanup unavailable.")?;
                    drop(output);
                    remembered = false;
                    body.as_object_mut().unwrap().remove("twoFactorProvider");
                    if let Some(mut s) = body.as_object_mut().unwrap().remove("twoFactorToken") {
                        wipe(&mut s);
                    }
                    continue;
                }
                if crate::auth::captcha(&reply.data) {
                    return Err(
                        "Bitwarden requires CAPTCHA. Complete sign-in in the official client or use a personal API key.",
                    );
                }
                if crate::auth::providers_present(&reply.data) {
                    if used_mfa {
                        return Err("Two-step code was rejected. Sign in again.");
                    }
                    if !crate::auth::provider_available(&reply.data, method) {
                        return Err(
                            "Selected two-step method is unavailable. Choose another method or use the official client.",
                        );
                    }
                    if method == "1" {
                        let email = SecretJson(
                            json!({"email":self.email,"masterPasswordHash":hash.as_str(),"deviceIdentifier":text(&self.device,"id")}),
                        );
                        self.call("POST", "/two-factor/send-email-login", Some(&email), false)?;
                    }
                    body["twoFactorToken"] = json!(challenge("two_factor")?.as_str());
                    body["twoFactorProvider"] = json!(method);
                    used_mfa = true;
                    continue;
                }
                if crate::auth::device_verification(&reply.data) {
                    if used_device {
                        return Err("Device verification code was rejected. Sign in again.");
                    }
                    body["newDeviceOtp"] = json!(challenge("device_verification")?.as_str());
                    used_device = true;
                    continue;
                }
                return Err(crate::auth::failure(&reply.data));
            };
            (master, response)
        } else {
            let body = SecretJson(
                json!({"grant_type":"client_credentials","scope":"api","client_id":self.client,"client_secret":text(self.p,"client_secret"),"deviceType":"7","deviceIdentifier":text(&self.device,"id"),"deviceName":"Turan for macOS"}),
            );
            let response = http::accepted(self.token(&body)?)?;
            self.set_tokens(&response)?;
            self.created = now();
            self.expires = self.created + self.minutes * 60;
            self.session = Some(Zeroizing::new("direct-v1".into()));
            let profile = self.call("GET", "/accounts/profile", None, true)?;
            self.email = text(&profile, "email").trim().to_lowercase();
            if self.client.strip_prefix("user.") != Some(text(&profile, "id")) {
                return Err("Personal API key belongs to another account.");
            }
            self.require_personal_profile(&profile)?;
            let pre = self.prelogin()?;
            let master = crypto::master(password, &self.email, &pre)?;
            // API-key tokens omit the wrapped key; retrieve it from the authenticated profile.
            let mut response = response;
            response["key"] = profile["key"].clone();
            (master, response)
        };
        if truth(&response, "forcePasswordReset")
            || truth(&response, "apiUseKeyConnector")
            || response["masterPasswordPolicy"]["enforceOnLogin"] == true
        {
            return Err("This account requires an official-client authentication policy check.");
        }
        self.set_tokens(&response)?;
        let wrapped = if !text(&response, "key").is_empty() {
            text(&response, "key")
        } else {
            text(
                &response["userDecryptionOptions"]["masterPasswordUnlock"],
                "masterKeyWrappedUserKey",
            )
        };
        let key = crypto::decrypt(wrapped, &crypto::stretch(&master)?)?;
        if key.len() != 64 {
            return Err("Unsupported vault key format. Use the official client.");
        }
        self.state["key"] = json!(B64.encode(key.as_slice()));
        self.state["wrapped_key"] = json!(wrapped);
        self.created = now();
        self.expires = self.created + self.minutes * 60;
        self.session = Some(Zeroizing::new("direct-v1".into()));
        self.account = self.account_identity(if self.mode == "api" {
            &self.client
        } else {
            &self.email
        });
        self.sync_check()?;
        let stamp = text(&self.state["sync"]["profile"], "securityStamp");
        if stamp.is_empty() {
            return Err("Missing account security stamp. Sign-in refused.");
        }
        self.state["security_stamp"] = json!(stamp);
        let token = text(&response, "twoFactorToken");
        if self.mode == "password" && values["remember_device"] == true && !token.is_empty() {
            if !http::valid_token(token) {
                return Err("Invalid remembered-device response.");
            }
            self.device_token = Some(Zeroizing::new(token.into()));
        }
        Ok(())
    }
    pub fn key_for(&self, item: &Value) -> Result<crypto::Key> {
        let user = crypto::decode(text(&self.state, "key"))?;
        if !text(item, "key").is_empty() {
            let item = crypto::decrypt(text(item, "key"), &user)?;
            if item.len() != 64 {
                return Err("Unsupported item key.");
            }
            Ok(item)
        } else {
            Ok(user)
        }
    }
    pub fn decrypted(&self, item: &Value, password: bool) -> Result<SecretJson> {
        let key = self.key_for(item)?;
        let mut data = SecretJson(item.clone());
        for field in ["name"] {
            if !text(item, field).is_empty() {
                data[field] = json!(crypto::string(text(item, field), &key)?.as_str());
            }
        }
        if let Some(login) = item.get("login").filter(|v| v.is_object()) {
            for field in ["username", "password"] {
                if field == "password" && !password {
                    data["login"][field] = Value::Null;
                    continue;
                }
                if !text(login, field).is_empty() {
                    data["login"][field] =
                        json!(crypto::string(text(login, field), &key)?.as_str());
                }
            }
            if let Some(uris) = login["uris"].as_array() {
                for (i, u) in uris.iter().enumerate() {
                    if !text(u, "uri").is_empty() {
                        data["login"]["uris"][i]["uri"] =
                            json!(crypto::string(text(u, "uri"), &key)?.as_str());
                    }
                }
            }
        }
        Ok(data)
    }
    pub fn entries(&self) -> Result<SecretJson> {
        self.check()?;
        let mut entries = Vec::new();
        for raw in self.state["sync"]["ciphers"]
            .as_array()
            .ok_or("Invalid vault sync.")?
        {
            if truth(raw, "organizationId") || raw["type"] != 1 || truth(raw, "deletedDate") {
                continue;
            }
            let item = self.decrypted(raw, false)?;
            entries.push(item.0.clone());
        }
        Ok(SecretJson(json!(entries)))
    }
    pub fn folders(&self) -> Result<SecretJson> {
        self.check()?;
        let key = crypto::decode(text(&self.state, "key"))?;
        let mut folders = self.state["sync"]["folders"].clone();
        for f in folders.as_array_mut().ok_or("Invalid folders.")? {
            if !text(f, "name").is_empty() {
                f["name"] = json!(crypto::string(text(f, "name"), &key)?.as_str());
            }
        }
        Ok(SecretJson(folders))
    }
    pub fn raw_item(&mut self, id: &str) -> Result<SecretJson> {
        let data = self.call("GET", &format!("/ciphers/{}", identifier(id)?), None, true)?;
        validate_item(&data)?;
        if data["viewPassword"] == false {
            return Err("This login does not allow password access.");
        }
        Ok(data)
    }
    pub fn get(&mut self, id: &str) -> Result<SecretJson> {
        let data = self.raw_item(id)?;
        self.decrypted(&data, false)
    }
    pub fn secret(&mut self, id: &str, column: &str) -> Result<Zeroizing<String>> {
        if !matches!(column, "password" | "username") {
            return Err("Unsupported clipboard action.");
        }
        let data = self.raw_item(id)?;
        let key = self.key_for(&data)?;
        let s = text(&data["login"], column);
        if s.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        crypto::string(s, &key)
    }
    pub fn trash(&mut self, id: &str) -> Result<()> {
        self.raw_item(id)?;
        self.call(
            "PUT",
            &format!("/ciphers/{}/delete", identifier(id)?),
            None,
            true,
        )?;
        self.sync_check()
    }
    pub fn save(
        &mut self,
        values: &Value,
        id: Option<&str>,
        _current: Option<SecretJson>,
    ) -> Result<()> {
        // Re-fetch immediately before mutation; the form's revision is verified in dispatch.
        let mut raw = if let Some(id) = id {
            self.raw_item(id)?
        } else {
            SecretJson(
                json!({"type":1,"organizationId":null,"folderId":null,"reprompt":0,"notes":null,"fields":null,"login":{"uris":[]}}),
            )
        };
        if let Some(expected) = values.get("_expected_revision").and_then(Value::as_str) {
            if revision(&raw)? != expected {
                return Err("This login changed. Reopen it before editing.");
            }
        }
        if raw["edit"] == false {
            return Err("This login is read-only.");
        }
        let key = self.key_for(&raw)?;
        let mut plain = if id.is_some() {
            self.decrypted(&raw, false)?
        } else {
            SecretJson(raw.0.clone())
        };
        update_login(&mut plain, values, id.is_some())?;
        raw["name"] = json!(crypto::encrypt(text(&plain, "name").as_bytes(), &key)?);
        raw["favorite"] = plain["favorite"].clone();
        raw["login"]["username"] = json!(crypto::encrypt(
            text(&plain["login"], "username").as_bytes(),
            &key
        )?);
        let password = text(values, "password");
        if !password.is_empty() {
            raw["login"]["password"] = json!(crypto::encrypt(password.as_bytes(), &key)?);
        }
        let uri = text(values, "uri").trim();
        if let Some(first) = raw["login"]["uris"]
            .as_array_mut()
            .and_then(|a| a.first_mut())
        {
            first["uri"] = json!(crypto::encrypt(uri.as_bytes(), &key)?);
            first["uriChecksum"] = json!(crypto::encrypt(
                B64.encode(Sha256::digest(uri.as_bytes())).as_bytes(),
                &key
            )?);
        } else if !uri.is_empty() {
            raw["login"]["uris"] = json!([{"uri":crypto::encrypt(uri.as_bytes(),&key)?,"match":null,"uriChecksum":crypto::encrypt(B64.encode(Sha256::digest(uri.as_bytes())).as_bytes(),&key)?}]);
        }
        raw["lastKnownRevisionDate"] = raw["revisionDate"].clone();
        // Response-only fields are not valid mutation arguments. Encrypted unmanaged fields are retained.
        for field in [
            "object",
            "id",
            "creationDate",
            "revisionDate",
            "deletedDate",
            "edit",
            "viewPassword",
            "organizationUseTotp",
            "collectionIds",
        ] {
            raw.as_object_mut().unwrap().remove(field);
        }
        let path = id
            .map(|id| format!("/ciphers/{id}"))
            .unwrap_or_else(|| "/ciphers".into());
        self.call(
            if id.is_some() { "PUT" } else { "POST" },
            &path,
            Some(&raw),
            true,
        )?;
        self.sync_check()
    }
}
fn challenge(kind: &str) -> Result<Zeroizing<String>> {
    let frame = json!({"turan_auth_challenge":kind});
    let mut out = std::io::stdout().lock();
    writeln!(out, "{frame}")
        .and_then(|_| out.flush())
        .map_err(|_| "Verification prompt unavailable.")?;
    drop(out);
    let raw = read_line(&mut std::io::stdin().lock(), 4096)?;
    let response =
        SecretJson(serde_json::from_slice(&raw).map_err(|_| "Invalid verification reply.")?);
    let code = text(&response, "code").trim();
    if code.is_empty() || code.len() > 1024 || code.chars().any(char::is_control) {
        return Err("Enter a valid verification code.");
    }
    Ok(Zeroizing::new(code.into()))
}

pub fn validate_item(v: &Value) -> Result<()> {
    if !v.is_object() || truth(v, "organizationId") || v["type"] != 1 || truth(v, "deletedDate") {
        return Err("Only active password login items are supported.");
    }
    if truth(v, "reprompt") {
        return Err(
            "This login requires master-password re-prompt. Open it in the official Bitwarden client.",
        );
    }
    Ok(())
}
pub fn revision(v: &Value) -> Result<String> {
    let s = text(v, "revisionDate");
    if s.is_empty() {
        return Err(
            "The server did not provide a revision. Reopen this login in the official client.",
        );
    }
    Ok(format!("{:x}", Sha256::digest(s.as_bytes()))[..16].into())
}
pub fn update_login(data: &mut Value, values: &Value, existing: bool) -> Result<()> {
    let name = text(values, "name").trim();
    if name.is_empty() || name.len() > 500 {
        return Err("Enter a name of at most 500 characters.");
    }
    let uri = text(values, "uri").trim();
    if !uri.is_empty() && !safe_url(uri) {
        return Err("Website must be an HTTP or HTTPS URL without embedded credentials.");
    }
    if existing {
        validate_item(data)?;
    }
    if !data.is_object() {
        return Err("Invalid login template.");
    }
    data["type"] = json!(1);
    data["name"] = json!(name);
    data["favorite"] = json!(values["favorite"] == true);
    if !data["login"].is_object() {
        data["login"] = json!({});
    }
    let login = &mut data["login"];
    login["username"] = json!(text(values, "username"));
    let password = text(values, "password");
    if !existing && password.is_empty() {
        return Err("Enter a password.");
    }
    if !password.is_empty() {
        wipe(&mut login["password"]);
        login["password"] = json!(password);
    }
    if !login["uris"].is_array() {
        login["uris"] = json!([]);
    }
    let uris = login["uris"].as_array_mut().ok_or("Invalid login URIs.")?;
    if let Some(first) = uris.first_mut() {
        if !first.is_object() {
            return Err("Invalid login URI.");
        }
        first["uri"] = json!(uri);
    } else if !uri.is_empty() {
        uris.push(json!({"uri":uri,"match":null}));
    }
    Ok(())
}
