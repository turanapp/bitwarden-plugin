use crate::{
    cli::{Backend, OfficialCli},
    security::*,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    path::{Path, PathBuf},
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
    pub directory: Option<tempfile::TempDir>,
    pub env: SecretEnv,
    pub backend: Box<dyn Backend>,
    pub identity_root: PathBuf,
}
impl<'a> Vault<'a> {
    pub fn new(p: &'a Value) -> Result<Self> {
        let minutes = p
            .get("timeout_minutes")
            .map(|v| {
                // Native Number inputs serialize through f64 (for example 60.0).
                let n = v.as_f64().ok_or("Lock timeout must be a number.")?;
                if !n.is_finite() || n.fract() != 0.0 || !(1.0..=43200.0).contains(&n) {
                    return Err("Lock timeout must be an integer between 1 and 43200 minutes.");
                }
                Ok(n as u64)
            })
            .transpose()?
            .unwrap_or(60);
        if !(1..=43200).contains(&minutes) {
            return Err("Lock timeout must be between 1 minute and 30 days (43200 minutes).");
        }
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
        if !matches!(mode.as_str(), "api" | "password") {
            return Err("Choose a supported sign-in method in plugin settings.");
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
            directory: None,
            env: SecretEnv::default(),
            backend: Box::new(OfficialCli {
                command: cli_command(p),
            }),
            identity_root,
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
        let root = encrypted_scratch()?;
        self.prepare_in(&root, incoming, now())
    }
    pub fn prepare_in(&mut self, root: &Path, incoming: Option<&str>, at: u64) -> Result<()> {
        let dir = tempfile::Builder::new()
            .prefix("turan-bw-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .map_err(|_| "Unable to prepare encrypted storage.")?;
        private_dir(dir.path())?;
        let tmp = dir.path().join("tmp");
        fs::create_dir(&tmp).map_err(|_| "Unable to prepare encrypted storage.")?;
        self.env = SecretEnv::default();
        for key in ["LANG", "LC_ALL"] {
            if let Ok(s) = std::env::var(key) {
                self.env.insert(key.into(), s);
            }
        }
        let path = dir.path().to_string_lossy().to_string();
        for key in ["HOME", "BITWARDENCLI_APPDATA_DIR"] {
            self.env.insert(key.into(), path.clone());
        }
        for key in ["TMPDIR", "XDG_CACHE_HOME"] {
            self.env
                .insert(key.into(), tmp.to_string_lossy().to_string());
        }
        self.env.insert("BW_NOINTERACTION".into(), "true".into());
        self.env
            .insert("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into());
        self.directory = Some(dir);
        if let Some(incoming) = incoming {
            if incoming.len() > MAX_STATE {
                return Err("Secure session is too large. Vault locked.");
            }
            let state =
                SecretJson(serde_json::from_str(incoming).map_err(|_| "Invalid vault session.")?);
            self.restore(&state, at)?;
            if self.session.is_some() {
                private_write(&self.path()?.join("data.json"), &bytes(&state["data"])?)?;
            }
        }
        Ok(())
    }
    pub fn restore(&mut self, state: &Value, at: u64) -> Result<()> {
        if self.mode == "password" {
            let candidate = text(state, "server_url");
            if crate::screens::server_choices(self.p)?
                .iter()
                .any(|c| text(c, "value") == candidate)
            {
                self.server = candidate.into();
            }
            self.email = text(state, "login_email").into();
            self.group = state
                .get("group")
                .and_then(Value::as_str)
                .unwrap_or("all")
                .into();
            self.account = self.account_identity(&self.email);
        }
        let created = state["created"]
            .as_u64()
            .ok_or("Invalid session deadline.")?;
        let expires = state["expires"]
            .as_u64()
            .ok_or("Invalid session deadline.")?
            .min(created.saturating_add(self.minutes * 60));
        if text(state, "account") == self.account && at < expires && at >= created {
            let session = text(state, "session");
            if session.is_empty()
                || session.len() > 4096
                || session.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err("Invalid vault session.");
            }
            self.session = Some(Zeroizing::new(session.into()));
            self.created = created;
            self.expires = expires;
        }
        Ok(())
    }
    pub fn path(&self) -> Result<&Path> {
        self.directory
            .as_ref()
            .map(|d| d.path())
            .ok_or("Encrypted storage is required.")
    }
    pub fn sync_check(&mut self) -> Result<()> {
        if self.session.is_some() {
            self.bw(&["sync"], None, None)?;
            self.require_personal_account()?;
        }
        Ok(())
    }
    pub fn outgoing(&mut self) -> Result<Option<SecretJson>> {
        if self.session.is_none() {
            return Ok(None);
        }
        let at = now();
        if at >= self.expires {
            self.lock();
            return Err("Vault session expired.");
        }
        let raw = private_read(&self.path()?.join("data.json"), MAX_STATE)?;
        let data = SecretJson(serde_json::from_slice(&raw).map_err(|_| "Invalid CLI state.")?);
        let state = SecretJson(
            json!({"server_url":self.server,"login_email":self.email,"group":self.group,"account":self.account,"session":self.session.as_ref().map(|s|s.as_str()),"created":self.created,"expires":self.expires,"data":data.0}),
        );
        let encoded = bytes(&state)?;
        if encoded.len() > MAX_STATE {
            return Err("Secure session is too large. Vault locked.");
        }
        let encoded = std::str::from_utf8(&encoded).map_err(|_| "Invalid vault session.")?;
        Ok(Some(SecretJson(
            json!({"data":encoded,"ttl_seconds":self.expires-at,"expires_at":self.expires}),
        )))
    }
    pub fn lock(&mut self) {
        self.session = None;
    }
    pub fn bw(
        &mut self,
        args: &[&str],
        input: Option<&str>,
        password: Option<&str>,
    ) -> Result<Zeroizing<String>> {
        let mut env = SecretEnv(self.env.0.clone());
        if let Some(session) = &self.session {
            if now() >= self.expires {
                self.lock();
                return Err("Session expired. Go back and unlock your vault.");
            }
            env.insert("BW_SESSION".into(), session.to_string());
        }
        if let Some(password) = password {
            env.insert("TURAN_BW_PASSWORD".into(), password.into());
        }
        if args.starts_with(&["login", "--apikey"]) {
            env.insert("BW_CLIENTID".into(), self.client.clone());
            env.insert(
                "BW_CLIENTSECRET".into(),
                text(self.p, "client_secret").into(),
            );
        }
        let out = self.backend.run(args, &env, input)?;
        if self.session.is_some() && now() >= self.expires {
            self.lock();
            return Err("Session expired. Unlock the vault again.");
        }
        Ok(out)
    }
    pub fn bw_json(&mut self, args: &[&str], input: Option<&str>) -> Result<SecretJson> {
        let out = self.bw(args, input, None)?;
        serde_json::from_str(&out)
            .map(SecretJson)
            .map_err(|_| "Bitwarden returned an unexpected response.")
    }
    pub fn unlock(&mut self, values: &Value) -> Result<()> {
        let password = text(values, "password");
        if password.is_empty() || password.len() > 16384 || password.contains('\0') {
            return Err("Enter your master password.");
        }
        if self.mode == "api"
            && (self.client.is_empty() || text(self.p, "client_secret").is_empty())
        {
            return Err(
                "Configure personal API credentials, or choose Email and master password in plugin settings.",
            );
        }
        let email = text(values, "email").trim();
        let method = values.get("method").and_then(Value::as_str).unwrap_or("0");
        if self.mode == "password" {
            if let Some(server) = values.get("server").and_then(Value::as_str) {
                if !crate::screens::server_choices(self.p)?
                    .iter()
                    .any(|c| text(c, "value") == server)
                {
                    return Err("Choose a configured Bitwarden server.");
                }
                self.server = server.into();
            }
            if !email.contains('@')
                || email.len() > 254
                || email.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err("Enter a valid Bitwarden email address.");
            }
            if !matches!(method, "0" | "1" | "3") {
                return Err("Choose a supported two-step verification method.");
            }
            self.email = email.into();
            self.account = self.account_identity(email);
        }
        self.lock();
        let path = self.path()?.join("data.json");
        if path.exists() {
            fs::remove_file(path).map_err(|_| "Unable to reset CLI state.")?;
        }
        let server = self.server.clone();
        self.bw(&["config", "server", &server], None, None)?;
        let session = if self.mode == "api" {
            self.bw(&["login", "--apikey"], None, None)?;
            self.bw(
                &["unlock", "--passwordenv", "TURAN_BW_PASSWORD", "--raw"],
                None,
                Some(password),
            )?
        } else {
            let mut env = SecretEnv(self.env.0.clone());
            env.insert("TURAN_BW_PASSWORD".into(), password.into());
            self.backend.login(&env, email, method)?
        };
        if session.is_empty()
            || session.len() > 4096
            || session.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("Unable to unlock this vault.");
        }
        self.session = Some(session);
        self.created = now();
        self.expires = self.created + self.minutes * 60;
        self.sync_check()?;
        if self.mode == "password" {
            remembered_email(self.p, Some(&self.email));
        }
        Ok(())
    }
    pub fn require_personal_account(&mut self) -> Result<()> {
        let org = self.bw_json(&["list", "organizations"], None)?;
        if !org.as_array().is_some_and(|a| a.is_empty()) {
            self.lock();
            return Err(
                "Organization policies cannot be verified by this adapter. Use the official Bitwarden client for this account.",
            );
        }
        Ok(())
    }
    pub fn get(&mut self, id: &str) -> Result<SecretJson> {
        let data = self.bw_json(&["get", "item", identifier(id)?], None)?;
        validate_item(&data)?;
        Ok(data)
    }
    pub fn save(
        &mut self,
        values: &Value,
        id: Option<&str>,
        current: Option<SecretJson>,
    ) -> Result<()> {
        let mut data = if let Some(current) = current {
            current
        } else if let Some(id) = id {
            self.get(id)?
        } else {
            self.bw_json(&["get", "template", "item"], None)?
        };
        update_login(&mut data, values, id.is_some())?;
        let raw = bytes(&data)?;
        let encoded = Zeroizing::new(STANDARD.encode(&raw));
        if let Some(id) = id {
            self.bw_json(&["edit", "item", identifier(id)?], Some(&encoded))?;
        } else {
            self.bw_json(&["create", "item"], Some(&encoded))?;
        }
        Ok(())
    }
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
