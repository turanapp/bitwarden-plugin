pub mod auth;
pub mod crypto;
#[cfg(feature = "synthetic-fixtures")]
pub mod fixture;
pub mod http;
pub mod screens;
pub mod security;
pub mod vault;
use security::*;
use serde_json::{Value, json};
pub fn handle(request: &Value) -> Result<SecretJson> {
    let empty = json!({});
    let p = request.get("preferences").unwrap_or(&empty);
    let mut vault = vault::Vault::new(p)?;
    #[cfg(feature = "synthetic-fixtures")]
    if std::env::args().any(|a| a == "--synthetic-api-fixture") {
        vault.transport = Box::new(fixture::Fixture::new(vault.identity_root.clone()));
    }
    if let Some(raw) = request.get("device").and_then(Value::as_str) {
        if raw.len() > 32768 {
            return Err("Invalid device credential.");
        }
        vault.device =
            SecretJson(serde_json::from_str(raw).map_err(|_| "Invalid device credential.")?);
    }
    let operation = (|| {
        if text(request, "type") == "query" {
            return Ok((
                SecretJson(
                    json!({"items":[screens::item("vault","Open Bitwarden Vault","vault",""),screens::item("forget-device","Forget Remembered Device","forget-device", "Remove this account’s saved two-step verification token")]}),
                ),
                None,
            ));
        }
        if text(request, "view_id") == "forget-device"
            || (text(request, "type") == "submit" && text(request, "action_id") == "forget_device")
        {
            if text(request, "type") == "submit" && text(request, "action_id") == "forget_device" {
                if text(&vault.device, "id").is_empty() {
                    return Err("Updated Turan host required.");
                }
                vault.device_token_rejected = true;
                return Ok((
                    SecretJson(screens::unlock_form(
                        vault.minutes,
                        p,
                        text(&request["values"], "email"),
                        text(&request["values"], "server"),
                        Some(
                            "Remembered device removed. Two-step verification will be required at the next login.",
                        ),
                    )?),
                    None,
                ));
            }
            return Ok((
                SecretJson(screens::forget_form(p, &vault.email, &vault.server)?),
                None,
            ));
        }
        let unlock = text(request, "type") == "submit" && text(request, "action_id") == "unlock";
        let incoming = request.get("session").and_then(Value::as_str);
        if incoming.is_none() && !unlock {
            if text(request, "type") == "secure_copy" {
                return Err("Vault locked.");
            }
            return Ok((
                SecretJson(screens::unlock_form(
                    vault.minutes,
                    p,
                    &vault.email,
                    &vault.server,
                    None,
                )?),
                None,
            ));
        }
        vault.prepare(if unlock { None } else { incoming })?;
        // Manual lock never waits for a remote sync or account lookup.
        if text(request, "view_id") != "lock" {
            vault.sync_check()?;
        }
        let mut response = screens::dispatch(request, &mut vault)?;
        if unlock && vault.session.is_some() && vault.mode == "password" {
            remembered_email(p, Some(&vault.email));
        }
        if vault.session.is_some()
            && matches!(text(&response, "type"), "search" | "detail" | "form")
        {
            response["expires_at"] = json!(vault.expires);
            response["expiry_view_id"] = json!("vault");
        }
        let session = vault.outgoing()?;
        Ok((response, session))
    })();
    match operation {
        Ok((response, session)) => {
            if session.is_some() && vault::now() >= vault.expires {
                return Err("Vault session expired.");
            }
            let mut envelope =
                json!({"response":response.0,"session":session.as_ref().map(|s|&s.0)});
            if text(request, "type") != "query" {
                envelope["device_token"] = json!(vault.device_token.as_ref().map(|s| s.as_str()));
                envelope["device_token_rejected"] = json!(vault.device_token_rejected);
            }
            Ok(SecretJson(envelope))
        }
        Err(error) => {
            vault.lock();
            if text(request, "type") == "secure_copy" {
                return Err(error);
            }
            let response = if text(request, "type") == "submit"
                && text(request, "action_id") == "unlock"
            {
                let selected = text(&request["values"], "server");
                let server = if screens::server_choices(p)?
                    .iter()
                    .any(|c| text(c, "value") == selected)
                {
                    selected
                } else {
                    &vault.server
                };
                screens::unlock_form(
                    vault.minutes,
                    p,
                    text(&request["values"], "email"),
                    server,
                    Some(error),
                )?
            } else {
                json!({"type":"detail","title":"Bitwarden","reset_navigation":true,"markdown":error,"actions":[screens::item("retry","Open Vault","vault","")]})
            };
            Ok(SecretJson(
                json!({"response":response,"session":null,"device_token_rejected":vault.device_token_rejected}),
            ))
        }
    }
}
