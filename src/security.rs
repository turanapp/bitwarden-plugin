use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, Read, Write},
    ops::{Deref, DerefMut},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};
pub type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_STATE: usize = 8 * 1024 * 1024;
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(v) => v.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}
pub struct SecretJson(pub Value);
impl Drop for SecretJson {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
impl Deref for SecretJson {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl DerefMut for SecretJson {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}
#[derive(Default)]
pub struct SecretEnv(pub BTreeMap<String, String>);
impl Deref for SecretEnv {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl DerefMut for SecretEnv {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for SecretEnv {
    fn drop(&mut self) {
        self.0.values_mut().for_each(|s| s.zeroize());
    }
}
pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
pub fn truth(v: &Value, key: &str) -> bool {
    v.get(key).is_some_and(|v| match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_i64() != Some(0),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    })
}
pub fn bytes(v: &Value) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|_| "Invalid vault data.")
}
pub fn read_line(reader: &mut impl BufRead, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(Vec::new());
    reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut b)
        .map_err(|_| "Unable to read request.")?;
    if b.is_empty() || b.len() > limit {
        return Err("Invalid request size.");
    }
    Ok(b)
}
pub fn server_url(value: &str) -> Result<String> {
    let v = value.trim().trim_end_matches('/');
    if v.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("Server URL must not contain whitespace or backslashes.");
    }
    let u = url::Url::parse(v).map_err(|_| "Set a valid HTTPS server URL in plugin settings.")?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("Set a valid HTTPS server URL in plugin settings.");
    }
    Ok(v.to_owned())
}
pub fn safe_url(v: &str) -> bool {
    !v.chars().any(char::is_control)
        && url::Url::parse(v).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
        })
}
pub fn identifier(v: &str) -> Result<&str> {
    if v.len() != 36
        || !v.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return Err("Invalid vault item.");
    }
    Ok(v)
}
pub fn private_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "Private directory unavailable.")?;
    if !m.is_dir()
        || m.file_type().is_symlink()
        || m.uid() != unsafe { libc::getuid() }
        || m.mode() & 0o077 != 0
    {
        return Err("Unsafe private directory.");
    }
    Ok(())
}
pub fn encrypted_scratch() -> Result<PathBuf> {
    if std::env::var("TURAN_PLUGIN_ENCRYPTED_TEMP").ok().as_deref() != Some("1") {
        return Err("Encrypted storage is required. Update Turan before unlocking.");
    }
    let root = PathBuf::from(
        std::env::var_os("TURAN_PLUGIN_TEMP_DIR").ok_or("Encrypted storage is required.")?,
    );
    if !root.is_absolute()
        || root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Invalid encrypted storage path.");
    }
    private_dir(&root)?;
    let meta = fs::metadata(&root).map_err(|_| "Encrypted storage validation failed.")?;
    let parent = fs::metadata(
        root.parent()
            .ok_or("Encrypted storage validation failed.")?,
    )
    .map_err(|_| "Encrypted storage validation failed.")?;
    if meta.dev() == parent.dev() {
        return Err("Encrypted storage validation failed.");
    }
    Ok(root)
}
pub fn private_read(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Private file unavailable.")?;
    let m = f.metadata().map_err(|_| "Private file unavailable.")?;
    if !m.is_file()
        || m.uid() != unsafe { libc::getuid() }
        || m.mode() & 0o077 != 0
        || m.len() > limit as u64
    {
        return Err("Unsafe private file.");
    }
    let mut b = Zeroizing::new(Vec::new());
    (&mut f)
        .take((limit + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| "Private file unavailable.")?;
    if b.len() > limit {
        return Err("Private file exceeds limit.");
    }
    Ok(b)
}
pub fn private_write(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "Unable to write private file.")?;
    f.write_all(data)
        .map_err(|_| "Unable to write private file.")
}
pub fn data_root() -> Option<PathBuf> {
    std::env::var_os("TURAN_PLUGIN_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| {
                PathBuf::from(h)
                    .join("Library/Application Support/Turan/plugin-data/bitwarden-plugin")
            })
        })
}
pub fn remember_at(root: &Path, p: &Value, email: Option<&str>) -> Result<String> {
    if !root.exists() {
        fs::create_dir_all(root).map_err(|_| "Email storage unavailable.")?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Email storage unavailable.")?;
    }
    private_dir(root)?;
    let path = root.join("remembered-email.json");
    if p.get("remember_email") == Some(&Value::Bool(false)) {
        if path.exists() || path.is_symlink() {
            fs::remove_file(path).map_err(|_| "Email storage unavailable.")?;
        }
        return Ok(String::new());
    }
    if let Some(email) = email {
        if path.is_symlink() {
            return Err("Unsafe email storage.");
        }
        let mut file = tempfile::Builder::new()
            .prefix(".email-")
            .tempfile_in(root)
            .map_err(|_| "Email storage unavailable.")?;
        let data = bytes(&serde_json::json!({"email":email}))?;
        file.write_all(&data)
            .map_err(|_| "Email storage unavailable.")?;
        file.persist(&path)
            .map_err(|_| "Email storage unavailable.")?;
        return Ok(email.to_owned());
    }
    let b = private_read(&path, 2048)?;
    let v: Value = serde_json::from_slice(&b).map_err(|_| "Invalid email storage.")?;
    let email = text(&v, "email");
    if email.len() > 254 {
        return Err("Invalid email storage.");
    }
    Ok(email.to_owned())
}
pub fn remembered_email(p: &Value, email: Option<&str>) -> String {
    data_root()
        .and_then(|r| remember_at(&r, p, email).ok())
        .unwrap_or_default()
}
pub fn trusted_cli(v: &str) -> Result<PathBuf> {
    let p = Path::new(v);
    if !p.is_absolute() {
        return Err("Configure an absolute path to the official bw CLI.");
    }
    let p = p
        .canonicalize()
        .map_err(|_| "Install the official bw CLI and configure its absolute path.")?;
    let m = fs::metadata(&p).map_err(|_| "CLI unavailable.")?;
    if !m.is_file()
        || !matches!(m.uid(), 0) && m.uid() != unsafe { libc::getuid() }
        || m.mode() & 0o022 != 0
        || m.mode() & 0o111 == 0
    {
        return Err("The CLI executable has unsafe ownership or permissions.");
    }
    Ok(p)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliSetupIssue {
    CliMissing,
    CliConfiguration,
    NodeMissing,
    NodeConfiguration,
    UnsupportedWrapper,
}
impl CliSetupIssue {
    pub fn message(self) -> &'static str {
        match self {
            Self::CliMissing => {
                "Install the official Bitwarden CLI or configure its absolute path."
            }
            Self::CliConfiguration => {
                "The Bitwarden CLI path, ownership or permissions need attention."
            }
            Self::NodeMissing => {
                "This Bitwarden CLI distribution needs Node.js. Install Node.js or configure its absolute path."
            }
            Self::NodeConfiguration => "The Node.js path, ownership or permissions need attention.",
            Self::UnsupportedWrapper => {
                "Select the official standalone bw executable or its direct Node entrypoint; shell wrappers are unsupported."
            }
        }
    }
}
pub fn cli_setup(p: &Value) -> std::result::Result<Vec<PathBuf>, CliSetupIssue> {
    let bw_value = p
        .get("bw_path")
        .and_then(Value::as_str)
        .unwrap_or("/opt/homebrew/bin/bw");
    let bw = trusted_cli(bw_value).map_err(|_| {
        if Path::new(bw_value).is_absolute() && !Path::new(bw_value).exists() {
            CliSetupIssue::CliMissing
        } else {
            CliSetupIssue::CliConfiguration
        }
    })?;
    let mut header = [0u8; 256];
    let n = File::open(&bw)
        .and_then(|mut f| f.read(&mut header))
        .map_err(|_| CliSetupIssue::CliConfiguration)?;
    let h = &header[..n];
    if h.starts_with(b"#!/usr/bin/env node") || h.starts_with(b"#!/usr/bin/node") {
        let node_value = p
            .get("node_path")
            .and_then(Value::as_str)
            .unwrap_or("/opt/homebrew/bin/node");
        let node = trusted_cli(node_value).map_err(|_| {
            if Path::new(node_value).is_absolute() && !Path::new(node_value).exists() {
                CliSetupIssue::NodeMissing
            } else {
                CliSetupIssue::NodeConfiguration
            }
        })?;
        return Ok(vec![node, bw]);
    }
    if h.starts_with(b"#!") {
        return Err(CliSetupIssue::UnsupportedWrapper);
    }
    Ok(vec![bw])
}
pub fn cli_command(p: &Value) -> Result<Vec<PathBuf>> {
    cli_setup(p).map_err(CliSetupIssue::message)
}
