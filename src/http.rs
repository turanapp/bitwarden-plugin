use crate::security::*;
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;
pub fn normalize(v: &mut Value) {
    match v {
        Value::Object(m) => {
            let old = std::mem::take(m);
            for (k, mut v) in old {
                normalize(&mut v);
                let mut chars = k.chars();
                let key = chars
                    .next()
                    .map(|c| c.to_lowercase().collect::<String>() + chars.as_str())
                    .unwrap_or_default();
                m.insert(key, v);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(normalize),
        _ => {}
    }
}
pub fn endpoints(server: &str) -> Result<(String, String)> {
    let canonical = server_url(server)?;
    Ok(match canonical.as_str() {
        "https://vault.bitwarden.com" => (
            "https://identity.bitwarden.com".into(),
            "https://api.bitwarden.com".into(),
        ),
        "https://vault.bitwarden.eu" => (
            "https://identity.bitwarden.eu".into(),
            "https://api.bitwarden.eu".into(),
        ),
        _ => (format!("{canonical}/identity"), format!("{canonical}/api")),
    })
}
pub struct Reply {
    pub status: u16,
    pub data: SecretJson,
}
pub trait Transport {
    fn send(
        &mut self,
        method: &str,
        url: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: &[u8],
        device: &str,
    ) -> Result<Reply>;
}
pub struct Http {
    agent: ureq::Agent,
}
fn secure_agent(tls: ureq::tls::TlsConfig) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(25)))
        .tls_config(tls)
        .build()
        .new_agent()
}
impl Default for Http {
    fn default() -> Self {
        Self {
            agent: secure_agent(ureq::tls::TlsConfig::default()),
        }
    }
}
impl Transport for Http {
    fn send(
        &mut self,
        method: &str,
        url: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: &[u8],
        device: &str,
    ) -> Result<Reply> {
        server_url(url.split('?').next().unwrap_or(url))?;
        let mut req = (match method {
            "GET" => self.agent.get(url).force_send_body(),
            "POST" => self.agent.post(url),
            "PUT" => self.agent.put(url),
            _ => return Err("Unsupported HTTP method."),
        })
        .header("Accept", "application/json")
        .header("Content-Type", content_type)
        .header("Device-Type", "7")
        .header("Device-Identifier", device)
        // This is our own version, not a fabricated official-client version.
        // The server uses it to gate account encryption formats we cannot support.
        .header("Bitwarden-Client-Name", "desktop")
        .header("Bitwarden-Client-Version", env!("CARGO_PKG_VERSION"))
        .header(
            "User-Agent",
            concat!("Turan-Bitwarden/", env!("CARGO_PKG_VERSION")),
        );
        if let Some(token) = bearer {
            if !valid_token(token) {
                return Err("Invalid access token.");
            }
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let mut response = req.send(body).map_err(
            |_| "Cannot connect securely to Bitwarden. Check the server and connection.",
        )?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(
                "Bitwarden redirected a sensitive request. Check the configured server URL.",
            );
        }
        let bytes = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(MAX_STATE as u64)
                .read_to_vec()
                .map_err(|_| "Bitwarden response is too large or incomplete.")?,
        );
        let mut value = if bytes.is_empty() {
            json!({})
        } else {
            match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(_) if matches!(status, 404 | 405) => json!({}),
                Err(_) => return Err("Unexpected Bitwarden server response."),
            }
        };
        normalize(&mut value);
        Ok(Reply {
            status,
            data: SecretJson(value),
        })
    }
}
pub fn valid_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16384 && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}
pub fn form(v: &Value) -> Result<Zeroizing<String>> {
    let m = v.as_object().ok_or("Invalid authentication request.")?;
    let mut encoder = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in m {
        encoder.append_pair(k, v.as_str().ok_or("Invalid authentication request.")?);
    }
    Ok(Zeroizing::new(encoder.finish()))
}
pub fn accepted(reply: Reply) -> Result<SecretJson> {
    match reply.status {
        200..=299 => Ok(reply.data),
        401 | 403 => Err("Bitwarden rejected the session. Sign in again."),
        409 => Err("This login changed. Reopen it before editing."),
        429 => Err("Too many requests. Please wait before retrying."),
        _ => Err("Bitwarden could not complete this request. Check the connection and try again."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::Arc,
    };
    fn tls_server(response: String) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                include_bytes!("../tests/fixtures/localhost-cert.der").to_vec(),
            )],
            rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../tests/fixtures/localhost-key.der").to_vec(),
            )
            .into(),
        )
        .unwrap();
        let task = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::new(config)).unwrap(),
                stream,
            );
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                match tls.read(&mut buffer) {
                    Ok(0) | Err(_) => return request,
                    Ok(n) => {
                        request.extend_from_slice(&buffer[..n]);
                        if request.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.flush();
            request
        });
        (format!("https://{addr}/api/sync"), task)
    }
    fn trusted() -> Http {
        let cert = ureq::tls::Certificate::from_der(include_bytes!(
            "../tests/fixtures/localhost-cert.der"
        ))
        .to_owned();
        Http {
            agent: secure_agent(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
                    .build(),
            ),
        }
    }
    #[test]
    fn tls_rejects_untrusted_certificates_before_sending_credentials() {
        let (url, server) = tls_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".into());
        assert!(
            Http::default()
                .send(
                    "POST",
                    &url,
                    Some("secret"),
                    "application/json",
                    b"sensitive",
                    "device"
                )
                .is_err()
        );
        assert!(server.join().unwrap().is_empty());
    }
    #[test]
    fn redirect_does_not_forward_bearer_or_body_to_another_destination() {
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let (url, server) = tls_server(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            destination.local_addr().unwrap()
        ));
        assert!(
            trusted()
                .send(
                    "POST",
                    &url,
                    Some("synthetic-access"),
                    "application/json",
                    b"synthetic-body",
                    "device"
                )
                .is_err()
        );
        let request = server.join().unwrap();
        assert!(String::from_utf8_lossy(&request).contains("synthetic-access"));
        assert!(destination.accept().is_err());
    }
    #[test]
    fn oversized_response_and_plain_http_are_rejected() {
        let (url, server) = tls_server(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_STATE + 1
        ));
        assert!(
            trusted()
                .send("GET", &url, None, "application/json", b"", "device")
                .is_err()
        );
        server.join().unwrap();
        assert!(
            Http::default()
                .send(
                    "POST",
                    "http://127.0.0.1:1",
                    None,
                    "application/json",
                    b"secret",
                    "device"
                )
                .is_err()
        );
    }
    #[test]
    fn auth_and_vault_requests_send_required_client_metadata_over_tls() {
        for (method, path, kind, body) in [
            (
                "POST",
                "/identity/connect/token",
                "application/x-www-form-urlencoded",
                b"grant_type=password".as_slice(),
            ),
            (
                "GET",
                "/api/accounts/profile",
                "application/json",
                b"".as_slice(),
            ),
        ] {
            let (url, server) = tls_server(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into(),
            );
            let mut endpoint = url::Url::parse(&url).unwrap();
            endpoint.set_path(path);
            let reply = trusted()
                .send(
                    method,
                    endpoint.as_str(),
                    None,
                    kind,
                    body,
                    "12345678-1234-4234-8234-123456789012",
                )
                .unwrap();
            assert_eq!(reply.status, 200);
            let request = String::from_utf8(server.join().unwrap()).unwrap();
            let headers: std::collections::HashMap<_, _> = request
                .lines()
                .skip(1)
                .take_while(|line| !line.is_empty())
                .filter_map(|line| line.split_once(':'))
                .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
                .collect();
            assert_eq!(
                headers.get("bitwarden-client-name").map(String::as_str),
                Some("desktop")
            );
            assert_eq!(
                headers.get("bitwarden-client-version").map(String::as_str),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                headers.get("user-agent").map(String::as_str),
                Some(concat!("Turan-Bitwarden/", env!("CARGO_PKG_VERSION")))
            );
        }
    }
}
