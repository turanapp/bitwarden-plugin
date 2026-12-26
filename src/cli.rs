use crate::security::*;
use std::{
    io::{Read, Write},
    os::fd::AsRawFd,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};
pub trait Backend {
    fn run(
        &mut self,
        args: &[&str],
        env: &SecretEnv,
        input: Option<&str>,
    ) -> Result<Zeroizing<String>>;
    fn login(&mut self, env: &SecretEnv, email: &str, method: &str) -> Result<Zeroizing<String>>;
}
pub struct OfficialCli {
    pub command: Result<Vec<PathBuf>>,
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn nonblock(fd: i32) -> Result<()> {
    unsafe {
        let f = libc::fcntl(fd, libc::F_GETFL);
        if f < 0 || libc::fcntl(fd, libc::F_SETFL, f | libc::O_NONBLOCK) < 0 {
            return Err("Unable to prepare CLI pipes.");
        }
    }
    Ok(())
}
fn drain(r: &mut impl Read, b: &mut Vec<u8>, max: usize) -> Result<bool> {
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        match r.read(&mut *chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                if b.len() + n > max {
                    return Err("The CLI returned an unexpected response.");
                }
                b.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Unable to read CLI response."),
        }
    }
}
fn strip_ansi(b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 27 && b.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < b.len() {
                let c = b[i];
                i += 1;
                if (0x40..=0x7e).contains(&c) {
                    break;
                }
            }
        } else {
            out.push(b[i]);
            i += 1
        }
    }
    out
}
fn contains(b: &[u8], v: &[u8]) -> bool {
    b.windows(v.len()).any(|w| w == v)
}
pub fn ask_verification(kind: &str) -> Result<Zeroizing<String>> {
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        serde_json::json!({"turan_auth_challenge":kind})
    )
    .and_then(|_| stdout.flush())
    .map_err(|_| "Verification was cancelled.")?;
    drop(stdout);
    let line = read_line(&mut std::io::stdin().lock(), 4096)?;
    let v = SecretJson(
        serde_json::from_slice(&line)
            .map_err(|_| "Sign-in verification was cancelled. Try again.")?,
    );
    let o = v.as_object().ok_or("Invalid verification response.")?;
    let code = text(&v, "code").trim();
    if o.len() != 1 || code.is_empty() || code.len() > 512 || code.chars().any(char::is_control) {
        return Err("Sign-in verification was cancelled. Try again.");
    }
    Ok(Zeroizing::new(code.to_owned()))
}
pub fn execute(
    command: &[PathBuf],
    args: &[&str],
    env: &SecretEnv,
    input: Option<&str>,
    email: Option<&str>,
    responder: &mut dyn FnMut(&str) -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    let (program, base) = command.split_first().ok_or("CLI unavailable.")?;
    let mut c = Command::new(program);
    c.args(base)
        .args(args)
        .env_clear()
        .envs(env.iter())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if email.is_some() {
        c.env_remove("BW_NOINTERACTION");
        c.env_remove("BW_SESSION");
    }
    let mut process = Process(
        c.spawn()
            .map_err(|_| "Bitwarden did not respond. Check the CLI installation and connection.")?,
    );
    let mut stdin = process.0.stdin.take();
    let mut stdout = process.0.stdout.take().ok_or("Missing CLI stdout.")?;
    let mut stderr = process.0.stderr.take().ok_or("Missing CLI stderr.")?;
    nonblock(stdout.as_raw_fd())?;
    nonblock(stderr.as_raw_fd())?;
    nonblock(stdin.as_ref().ok_or("Missing CLI stdin.")?.as_raw_fd())?;
    let mut out = Zeroizing::new(Vec::new());
    let mut diagnostic = Zeroizing::new(Vec::new());
    let mut pending = Zeroizing::new(input.unwrap_or("").as_bytes().to_vec());
    let mut written = 0;
    let mut handled = [false; 3];
    let end = Instant::now() + Duration::from_secs(if email.is_some() { 110 } else { 90 });
    loop {
        if Instant::now() >= end {
            return Err("Bitwarden did not respond. Check the CLI installation and connection.");
        }
        let done_out = drain(
            &mut stdout,
            &mut out,
            if email.is_some() {
                65536
            } else {
                16 * 1024 * 1024
            },
        )?;
        let done_err = drain(&mut stderr, &mut diagnostic, 131072)?;
        if let Some(email) = email {
            let clean = strip_ansi(&diagnostic);
            if contains(&clean, b"Email address:") && !handled[0] {
                pending.extend_from_slice(email.as_bytes());
                pending.push(b'\n');
                handled[0] = true;
            }
            for (index, marker, kind) in [
                (1, b"Two-step login code:".as_slice(), "two_factor"),
                (
                    2,
                    b"New device verification required. Enter OTP sent to login email:".as_slice(),
                    "device_verification",
                ),
            ] {
                if contains(&clean, marker) && !handled[index] {
                    let code = responder(kind)?;
                    pending.extend_from_slice(code.as_bytes());
                    pending.push(b'\n');
                    handled[index] = true;
                }
            }
            if contains(&clean, b"Two-step login method:") {
                return Err("Choose a supported verification method in the sign-in form.");
            }
        }
        if let Some(pipe) = stdin.as_mut() {
            if written < pending.len() {
                match pipe.write(&pending[written..]) {
                    Ok(n) => written += n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err("Unable to send CLI input."),
                }
            }
            if written == pending.len() {
                pending.zeroize();
                pending.clear();
                written = 0;
                if email.is_none() {
                    stdin.take();
                }
            }
        }
        if done_out && done_err {
            if let Some(status) = process
                .0
                .try_wait()
                .map_err(|_| "Bitwarden request failed.")?
            {
                if !status.success() {
                    let lower = Zeroizing::new(
                        diagnostic
                            .iter()
                            .chain(out.iter())
                            .map(u8::to_ascii_lowercase)
                            .collect::<Vec<_>>(),
                    );
                    if email.is_some()
                        && [
                            "authentication request",
                            "client_secret",
                            "captcha",
                            "coming from a bot",
                        ]
                        .iter()
                        .any(|m| contains(&lower, m.as_bytes()))
                    {
                        return Err(
                            "Bitwarden requires an additional authentication challenge. Use the optional personal API-key method in plugin settings.",
                        );
                    }
                    return Err(if email.is_some() {
                        "Sign-in failed. Check your email, master password and verification method."
                    } else {
                        "Bitwarden request failed. Check credentials, connectivity and item permissions."
                    });
                }
                let value = std::str::from_utf8(&out)
                    .map_err(|_| "Bitwarden returned an unexpected response.")?
                    .trim();
                if email.is_some()
                    && (value.is_empty()
                        || value.len() > 4096
                        || value.chars().any(|c| c.is_whitespace() || c.is_control()))
                {
                    return Err("The CLI did not return a valid session.");
                }
                return Ok(Zeroizing::new(value.to_owned()));
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
impl Backend for OfficialCli {
    fn run(
        &mut self,
        args: &[&str],
        env: &SecretEnv,
        input: Option<&str>,
    ) -> Result<Zeroizing<String>> {
        let mut args = args.to_vec();
        args.push("--nointeraction");
        execute(
            self.command.as_ref().map_err(|e| *e)?,
            &args,
            env,
            input,
            None,
            &mut ask_verification,
        )
    }
    fn login(&mut self, env: &SecretEnv, email: &str, method: &str) -> Result<Zeroizing<String>> {
        execute(
            self.command.as_ref().map_err(|e| *e)?,
            &[
                "login",
                "--passwordenv",
                "TURAN_BW_PASSWORD",
                "--method",
                method,
                "--raw",
            ],
            env,
            None,
            Some(email),
            &mut ask_verification,
        )
    }
}
