use std::io::Write;
use turan_bitwarden::{handle, security::*};
fn run() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let line = read_line(&mut std::io::stdin().lock(), 16 * 1024 * 1024)?;
    let request = SecretJson(serde_json::from_slice(&line).map_err(|_| "Invalid request.")?);
    let response = handle(&request)?;
    let output = bytes(&response)?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|_| stdout.write_all(b"\n"))
        .and_then(|_| stdout.flush())
        .map_err(|_| "Output unavailable.")
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(run);
    if !matches!(result, Ok(Ok(()))) {
        std::process::exit(1)
    }
}
