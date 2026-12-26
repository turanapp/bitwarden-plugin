use crate::{
    security::*,
    vault::{Vault, revision},
};
use serde_json::{Value, json};
pub fn item(id: &str, title: &str, route: &str, subtitle: &str) -> Value {
    json!({"id":id,"title":title,"subtitle":subtitle,"action":if route=="lock"{json!({"type":"lock_session","view_id":route})}else{json!({"type":"view","view_id":route})}})
}
fn field(id: &str, label: &str, kind: &str, default: Option<Value>, required: bool) -> Value {
    let mut v = json!({"id":id,"label":label,"type":kind,"required":required});
    if let Some(default) = default {
        v["default"] = default;
    }
    v
}
fn form(title: &str, fields: Vec<Value>, action: &str, label: &str) -> Value {
    json!({"type":"form","title":title,"fields":fields,"action_id":action,"submit_label":label})
}
pub fn server_choices(p: &Value) -> Result<Vec<Value>> {
    let mut c = vec![
        json!({"label":"Bitwarden US","value":"https://vault.bitwarden.com"}),
        json!({"label":"Bitwarden EU","value":"https://vault.bitwarden.eu"}),
    ];
    let server = server_url(
        p.get("server_url")
            .and_then(Value::as_str)
            .unwrap_or("https://vault.bitwarden.com"),
    )?;
    if !c.iter().any(|c| text(c, "value") == server) {
        c.push(json!({"label":"Custom server (Settings)","value":server}));
    }
    Ok(c)
}
pub fn unlock_form(
    minutes: u64,
    p: &Value,
    email: &str,
    server: &str,
    message: Option<&str>,
) -> Result<Value> {
    let saved = remembered_email(p, None);
    let email = if email.is_empty() { &saved } else { email };
    let api =
        p.get("auth_mode")
            .and_then(Value::as_str)
            .unwrap_or(if text(p, "client_id").is_empty() {
                "password"
            } else {
                "api"
            })
            == "api";
    let mut fields = Vec::new();
    if !api {
        let mut f = field("server", "Server", "select", Some(json!(server)), false);
        f["choices"] = json!(server_choices(p)?);
        fields.push(f);
        fields.push(field(
            "email",
            "Bitwarden email",
            "text",
            Some(json!(email)),
            true,
        ));
    }
    fields.push(field(
        "password",
        &format!("Master password · locks after {minutes} minutes"),
        "password",
        None,
        true,
    ));
    if !api {
        let mut f = field(
            "method",
            "Two-step method (if enabled)",
            "select",
            Some(json!("0")),
            false,
        );
        f["choices"] = json!([{"label":"Authenticator app","value":"0"},{"label":"Email","value":"1"},{"label":"YubiKey OTP","value":"3"}]);
        fields.push(f);
    }
    let mut screen = form(
        if api {
            "Unlock Bitwarden"
        } else {
            "Sign in to Bitwarden"
        },
        fields,
        "unlock",
        if api { "Unlock Vault" } else { "Sign In" },
    );
    screen["reset_navigation"] = json!(true);
    if let Some(m) = message {
        screen["message"] = json!(m);
    }
    Ok(screen)
}
fn urls(v: &Value) -> Vec<String> {
    v["login"]["uris"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|u| u["uri"].as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
pub fn edit_form(data: Option<&Value>, id: Option<&str>) -> Result<Value> {
    let empty = json!({});
    let d = data.unwrap_or(&empty);
    let action = if let Some(id) = id {
        format!("save:{id}:{}", revision(d)?)
    } else {
        "save:new".into()
    };
    Ok(form(
        if id.is_some() {
            "Edit Login"
        } else {
            "New Login"
        },
        vec![
            field("name", "Name", "text", Some(json!(text(d, "name"))), true),
            field(
                "username",
                "Username",
                "text",
                Some(json!(text(&d["login"], "username"))),
                false,
            ),
            field(
                "password",
                if id.is_some() {
                    "New password (blank keeps current)"
                } else {
                    "Password"
                },
                "password",
                None,
                id.is_none(),
            ),
            field(
                "uri",
                "Website",
                "text",
                Some(json!(urls(d).first().cloned().unwrap_or_default())),
                false,
            ),
            field(
                "favorite",
                "Favorite",
                "boolean",
                Some(json!(d["favorite"] == true)),
                false,
            ),
        ],
        &action,
        if id.is_some() {
            "Save Login"
        } else {
            "Create Login"
        },
    ))
}
pub fn list_from(entries: &Value, folders: &Value, query: &str, group: &str) -> Result<Value> {
    let mut choices = vec![
        json!({"label":"All Logins","value":"all"}),
        json!({"label":"Favorites","value":"favorites"}),
    ];
    let folders = folders.as_array().ok_or("Invalid folder response.")?;
    for f in folders.iter().take(30) {
        choices.push(json!({"label":if text(f,"name").is_empty(){"Folder".into()}else{text(f,"name").chars().take(200).collect::<String>()},"value":text(f,"id")}));
    }
    let group = if choices.iter().any(|c| text(c, "value") == group) {
        group
    } else {
        "all"
    };
    let query_lower = unicase::UniCase::new(query).to_folded_case();
    let mut matches = Vec::new();
    for e in entries.as_array().ok_or("Invalid vault response.")? {
        if truth(e, "organizationId") || e["type"] != 1 || truth(e, "deletedDate") {
            continue;
        }
        if group == "favorites" && e["favorite"] != true {
            continue;
        }
        if !matches!(group, "all" | "favorites") && text(e, "folderId") != group {
            continue;
        }
        let search = format!(
            "{} {} {}",
            text(e, "name"),
            text(&e["login"], "username"),
            urls(e).join(" ")
        );
        let search = unicase::UniCase::new(search).to_folded_case();
        if !search.contains(&query_lower) {
            continue;
        }
        matches.push(e);
    }
    matches.sort_by_key(|e| {
        (
            e["favorite"] != true,
            unicase::UniCase::new(text(e, "name")).to_folded_case(),
        )
    });
    let mut rows = vec![
        item("new", "New Login", "new", "Create a password login"),
        item(
            "lock",
            "Lock Vault",
            "lock",
            "Clear the current vault session",
        ),
        item("sync", "Sync Vault", "sync", "Refresh from Bitwarden"),
    ];
    for row in &mut rows {
        row["kind"] = json!("action");
    }
    for e in matches.iter().take(47) {
        let id = identifier(text(e, "id"))?;
        let username = text(&e["login"], "username");
        let folder = folders
            .iter()
            .find(|f| text(f, "id") == text(e, "folderId"))
            .map(|f| text(f, "name"))
            .unwrap_or("");
        let subtitle = [
            if e["favorite"] == true {
                "Favorite"
            } else {
                ""
            },
            username,
            folder,
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
        let mut row = item(
            id,
            if text(e, "name").is_empty() {
                "Untitled Login"
            } else {
                text(e, "name")
            },
            &format!("item:{id}"),
            &subtitle,
        );
        row["kind"] = json!("password");
        row["actions"] = json!([
 {"id":"copy-password","title":"Copy Password","action":{"type":"secure_copy","action_id":format!("password:{id}")}},
 {"id":"copy-username","title":"Copy Username","action":{"type":"secure_copy","action_id":format!("username:{id}")}},item("details","View Login",&format!("item:{id}"),""),item("edit","Edit Login",&format!("edit:{id}"),""),item("delete","Move to Trash…",&format!("delete:{id}"),"")]);
        rows.push(row);
    }
    let mut f = field("folder", "Folder", "select", Some(json!(group)), false);
    f["choices"] = json!(choices);
    Ok(
        json!({"type":"search","reset_navigation":true,"title":"Bitwarden Vault","placeholder":"Search vault…","query":query,"action_id":"search","submit_label":"Search","fields":[f],"items":rows,"markdown":format!("{} logins{}",matches.len(),if matches.len()>47{" · Showing 47. Refine your search."}else{""})}),
    )
}
pub fn list_screen(vault: &mut Vault<'_>, query: &str, group: Option<&str>) -> Result<Value> {
    let entries = vault.bw_json(&["list", "items"], None)?;
    let folders = vault.bw_json(&["list", "folders"], None)?;
    let group = group.unwrap_or(&vault.group);
    let screen = list_from(&entries, &folders, query, group)?;
    vault.group = text(&screen["fields"][0], "default").into();
    Ok(screen)
}
pub fn detail(data: &Value, id: &str) -> Value {
    let mut actions = vec![
        json!({"id":"password","title":"Copy Password","action":{"type":"secure_copy","action_id":format!("password:{id}")}}),
        json!({"id":"username","title":"Copy Username","action":{"type":"secure_copy","action_id":format!("username:{id}")}}),
        json!({"id":"reveal","title":"Reveal Password for 15 Seconds","action":{"type":"reveal_secret","action_id":format!("password:{id}")}}),
        item("edit", "Edit Login", &format!("edit:{id}"), ""),
        item("delete", "Move to Trash…", &format!("delete:{id}"), ""),
        item("vault", "Back to Vault", "vault", ""),
        item("lock", "Lock Vault", "lock", ""),
    ];
    let uris = urls(data);
    if let Some(uri) = uris.first().filter(|u| safe_url(u)) {
        actions.insert(
            2,
            json!({"id":"open","title":"Open Website","action":{"type":"open_url","url":uri}}),
        );
    }
    let username = text(&data["login"], "username");
    json!({"type":"detail","title":if text(data,"name").is_empty(){"Login".into()}else{text(data,"name").chars().take(200).collect::<String>()},"markdown":"","fields":[{"label":"Username","value":if username.is_empty(){"—"}else{username}},{"label":"Password","value":"••••••••"},{"label":"Website","value":if uris.is_empty(){"—".into()}else{uris.join("\n")}}],"actions":actions})
}
pub fn dispatch(request: &Value, vault: &mut Vault<'_>) -> Result<SecretJson> {
    let kind = text(request, "type");
    let route = request
        .get("view_id")
        .and_then(Value::as_str)
        .unwrap_or("vault");
    let values = &request["values"];
    let action = text(request, "action_id");
    if kind == "query" {
        return Ok(SecretJson(
            json!({"items":[item("vault","Open Bitwarden Vault","vault","")]}),
        ));
    }
    if kind == "submit" && action == "unlock" {
        vault.unlock(values)?;
        return list_screen(vault, "", None).map(SecretJson);
    }
    if vault.session.is_none() {
        if kind == "secure_copy" {
            return Err("Vault is locked.");
        }
        return unlock_form(vault.minutes, vault.p, &vault.email, &vault.server, None)
            .map(SecretJson);
    }
    if kind == "secure_copy" {
        let (column, id) = action
            .split_once(':')
            .ok_or("Unsupported clipboard action.")?;
        if !matches!(column, "password" | "username") {
            return Err("Unsupported clipboard action.");
        }
        let data = vault.get(id)?;
        return Ok(SecretJson(json!({"text":text(&data["login"],column)})));
    }
    if kind == "submit" {
        let (verb, id) = action.split_once(':').unwrap_or((action, ""));
        match verb {
            "save" => {
                if id == "new" {
                    vault.save(values, None, None)?
                } else {
                    let (id, expected) = id.split_once(':').ok_or("Invalid vault item.")?;
                    let current = vault.get(id)?;
                    if revision(&current)? != expected {
                        return Err("This login changed. Reopen it before editing.");
                    }
                    vault.save(values, Some(id), Some(current))?;
                }
                return list_screen(vault, "", None).map(SecretJson);
            }
            "delete" => {
                if values["confirm"] != true {
                    return Err("Confirm moving this login to Trash.");
                }
                vault.get(id)?;
                vault.bw(&["delete", "item", identifier(id)?], None, None)?;
                return list_screen(vault, "", None).map(SecretJson);
            }
            "search" => {
                return list_screen(
                    vault,
                    text(values, "text"),
                    Some(
                        values
                            .get("folder")
                            .and_then(Value::as_str)
                            .unwrap_or("all"),
                    ),
                )
                .map(SecretJson);
            }
            _ => return Err("Unknown form action."),
        }
    }
    let response = match route {
        "lock" => {
            vault.lock();
            unlock_form(vault.minutes, vault.p, &vault.email, &vault.server, None)?
        }
        "sync" => {
            vault.bw(&["sync"], None, None)?;
            list_screen(vault, "", None)?
        }
        "vault" => list_screen(vault, "", None)?,
        "new" => edit_form(None, None)?,
        _ => {
            let (verb, id) = route.split_once(':').ok_or("Unknown vault page.")?;
            identifier(id)?;
            let data = vault.get(id)?;
            match verb {
                "item" => detail(&data, id),
                "edit" => edit_form(Some(&data), Some(id))?,
                "delete" => form(
                    "Move Login to Trash",
                    vec![field(
                        "confirm",
                        &format!(
                            "Move “{}” to Trash?",
                            text(&data, "name").chars().take(100).collect::<String>()
                        ),
                        "boolean",
                        Some(json!(false)),
                        false,
                    )],
                    &format!("delete:{id}"),
                    "Move to Trash",
                ),
                _ => return Err("Unknown vault page."),
            }
        }
    };
    Ok(SecretJson(response))
}

pub fn cli_setup_screen(issue: CliSetupIssue) -> Value {
    let (title, instructions) = match issue {
        CliSetupIssue::CliMissing => (
            "Install Bitwarden CLI",
            "Bitwarden needs the official Bitwarden CLI on this Mac.\n\nInstall it using the official guide below. Then open **Turan Settings → Plugins → Bitwarden → Configure** and set **Official bw CLI absolute path**.\n\nTypical locations: `/opt/homebrew/bin/bw` on Apple Silicon, or `/usr/local/bin/bw` on Intel. If it is already installed elsewhere, select its actual absolute path.\n\nChoose **Check Again** when setup is complete.",
        ),
        CliSetupIssue::NodeMissing => (
            "Node.js is required",
            "The selected Bitwarden CLI uses Node.js, but the configured Node executable was not found.\n\nInstall Node.js, then set **Node absolute path** in **Turan Settings → Plugins → Bitwarden → Configure**. You can also use Bitwarden’s official standalone CLI, which does not require Node.js.\n\nChoose **Check Again** when setup is complete.",
        ),
        CliSetupIssue::NodeConfiguration => (
            "Check Node.js configuration",
            "The configured Node executable cannot be used safely. Its path must be absolute, executable, and have safe ownership and permissions.\n\nReview **Node absolute path** in **Turan Settings → Plugins → Bitwarden → Configure**. Reinstall Node.js from its official source if needed, then choose **Check Again**.",
        ),
        CliSetupIssue::CliConfiguration => (
            "Check Bitwarden CLI configuration",
            "The configured Bitwarden CLI cannot be used safely. Its path must be absolute, executable, and have safe ownership and permissions.\n\nReview **Official bw CLI absolute path** in **Turan Settings → Plugins → Bitwarden → Configure**. Reinstall the official CLI if needed, then choose **Check Again**.",
        ),
        CliSetupIssue::UnsupportedWrapper => (
            "Choose the official Bitwarden CLI",
            "The selected executable is a shell or interpreter wrapper. Choose Bitwarden’s official standalone executable, or the direct Node entrypoint with an explicit Node path.\n\nUpdate **Turan Settings → Plugins → Bitwarden → Configure**, then choose **Check Again**.",
        ),
    };
    let mut actions = vec![
        json!({"id":"cli-guide","title":"Open Official Installation Guide","action":{"type":"open_url","url":"https://bitwarden.com/help/cli/"}}),
    ];
    if matches!(
        issue,
        CliSetupIssue::NodeMissing | CliSetupIssue::NodeConfiguration
    ) {
        actions.push(json!({"id":"node-guide","title":"Open Node.js Website","action":{"type":"open_url","url":"https://nodejs.org/"}}));
    }
    actions.push(item(
        "retry",
        "Check Again",
        "vault",
        "Check the configured CLI and Node paths",
    ));
    json!({"type":"detail","title":title,"reset_navigation":true,"markdown":instructions,"actions":actions})
}
