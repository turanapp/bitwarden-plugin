pub mod cli;
pub mod screens;
pub mod security;
pub mod vault;
use security::*;
use serde_json::{Value, json};
pub fn handle(request: &Value) -> Result<SecretJson> {
    let empty = json!({});
    let p = request.get("preferences").unwrap_or(&empty);
    // Dependency setup is a normal, actionable screen, before asking for secrets
    // or preparing any CLI workspace. Discovery remains available without a CLI.
    if text(request, "type") != "query" {
        if let Err(issue) = cli_setup(p) {
            if text(request, "type") == "secure_copy" {
                return Err(issue.message());
            }
            return Ok(SecretJson(
                json!({"response":screens::cli_setup_screen(issue),"session":null}),
            ));
        }
    }
    let mut vault = vault::Vault::new(p)?;
    let operation = (|| {
        if text(request, "type") == "query" {
            return Ok((
                SecretJson(
                    json!({"items":[screens::item("vault","Open Bitwarden Vault","vault","")]}),
                ),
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
            Ok(SecretJson(
                json!({"response":response.0,"session":session.as_ref().map(|s|&s.0)}),
            ))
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
            Ok(SecretJson(json!({"response":response,"session":null})))
        }
    }
}
