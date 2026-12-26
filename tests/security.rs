use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    fs,
    io::Cursor,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    rc::Rc,
};
use turan_bitwarden::{cli::Backend, screens::*, security::*, vault::*};
use zeroize::Zeroizing;
fn private_temp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}
const ID: &str = "12345678-1234-1234-1234-123456789012";
fn entry() -> Value {
    json!({"id":ID,"type":1,"name":"Github","revisionDate":"rev1","login":{"username":"ada","password":"DO_NOT_LEAK","totp":"KEEP_TOTP","uris":[{"uri":"https://github.com","match":1},{"uri":"https://example.com","match":0}]},"notes":"KEEP_NOTES","fields":[{"name":"hidden","value":"KEEP_FIELD","type":1}],"favorite":true})
}
#[derive(Default)]
struct Recording {
    responses: VecDeque<Value>,
    calls: Vec<(Vec<String>, BTreeMap<String, String>, Option<String>)>,
}
struct Mock(Rc<RefCell<Recording>>);
impl Backend for Mock {
    fn run(
        &mut self,
        args: &[&str],
        env: &SecretEnv,
        input: Option<&str>,
    ) -> Result<Zeroizing<String>> {
        let mut r = self.0.borrow_mut();
        r.calls.push((
            args.iter().map(|s| s.to_string()).collect(),
            env.0.clone(),
            input.map(str::to_owned),
        ));
        let value = r.responses.pop_front().ok_or("Unexpected CLI call.")?;
        Ok(Zeroizing::new(serde_json::to_string(&value).unwrap()))
    }
    fn login(&mut self, _: &SecretEnv, _: &str, _: &str) -> Result<Zeroizing<String>> {
        Err("Unexpected login.")
    }
}
fn mocked<'a>(p: &'a Value, responses: Vec<Value>) -> (Vault<'a>, Rc<RefCell<Recording>>) {
    let r = Rc::new(RefCell::new(Recording {
        responses: responses.into(),
        ..Default::default()
    }));
    let mut v = Vault::new(p).unwrap();
    v.backend = Box::new(Mock(r.clone()));
    (v, r)
}
fn unlocked(v: &mut Vault<'_>) {
    v.session = Some(Zeroizing::new("SYNTHETIC_SESSION".into()));
    v.created = now();
    v.expires = now() + 300;
}
#[test]
fn default_is_one_hour_and_thirty_days_is_maximum() {
    assert_eq!(Vault::new(&json!({})).unwrap().minutes, 60);
    for n in [1, 61, 1440, 43200] {
        assert_eq!(
            Vault::new(&json!({"timeout_minutes":n})).unwrap().minutes,
            n
        )
    }
    for n in [0, 43201] {
        assert!(Vault::new(&json!({"timeout_minutes":n})).is_err())
    }
    assert!(Vault::new(&json!({"timeout_minutes":1.5})).is_err());
}
#[test]
fn server_rejects_insecure_credential_whitespace_and_fragment_urls() {
    for u in [
        "http://localhost",
        "https://u:p@example.com",
        "file:///tmp/vault",
        "https://a.com?token=secret",
        "https://a.com/#x",
        "https://a.com/\npath",
        "https://a.com/\\path",
    ] {
        assert!(server_url(u).is_err(), "{u}")
    }
    assert_eq!(
        server_url("https://example.com/").unwrap(),
        "https://example.com"
    );
}
#[test]
fn item_ids_cannot_inject_arguments() {
    for id in [
        "../item",
        "--raw",
        "123",
        "12345678-1234-1234-1234-12345678901z",
    ] {
        assert!(identifier(id).is_err())
    }
    assert!(identifier(ID).is_ok());
}
#[test]
fn lists_never_expose_password_notes_or_hidden_fields() {
    let mut card = entry();
    card["type"] = json!(3);
    let screen = list_from(&json!([entry(), card]), &json!([]), "", "all").unwrap();
    let raw = screen.to_string();
    for secret in ["DO_NOT_LEAK", "KEEP_TOTP", "KEEP_NOTES", "KEEP_FIELD"] {
        assert!(!raw.contains(secret))
    }
    assert_eq!(screen["items"].as_array().unwrap().len(), 4);
    assert_eq!(
        screen["items"][3]["actions"][0]["action"]["type"],
        "secure_copy"
    );
}
#[test]
fn row_kinds_and_favorite_filter_are_preserved() {
    let screen = list_from(&json!([entry()]), &json!([]), "", "favorites").unwrap();
    assert_eq!(screen["fields"][0]["default"], "favorites");
    for i in 0..3 {
        assert_eq!(screen["items"][i]["kind"], "action")
    }
    assert_eq!(screen["items"][3]["kind"], "password");
}
#[test]
fn unicode_search_preserves_full_casefold() {
    let mut e = entry();
    e["name"] = json!("Straße");
    assert_eq!(
        list_from(&json!([e]), &json!([]), "STRASSE", "all").unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
}
#[test]
fn details_use_label_value_rows_and_remain_masked() {
    let screen = detail(&entry(), ID);
    assert_eq!(screen["fields"][0]["label"], "Username");
    assert_eq!(screen["fields"][1]["value"], "••••••••");
    assert_eq!(screen["fields"][2]["label"], "Website");
    assert_eq!(screen["markdown"], "");
    assert!(!screen.to_string().contains("DO_NOT_LEAK"));
}
#[test]
fn edit_does_not_prefill_password_or_hidden_fields() {
    let screen = edit_form(Some(&entry()), Some(ID)).unwrap();
    assert_eq!(screen["fields"][2]["type"], "password");
    assert!(screen["fields"][2].get("default").is_none());
    assert!(!screen.to_string().contains("DO_NOT_LEAK"));
}
#[test]
fn edits_preserve_unmanaged_fields_and_matching_rules() {
    let mut e = entry();
    let old = e.clone();
    update_login(&mut e,&json!({"name":"Edited","username":"new","password":"","uri":"https://new.example","favorite":false}),true).unwrap();
    assert_eq!(e["login"]["password"], old["login"]["password"]);
    assert_eq!(e["login"]["totp"], old["login"]["totp"]);
    assert_eq!(e["login"]["uris"][1], old["login"]["uris"][1]);
    assert_eq!(e["login"]["uris"][0]["match"], 1);
    for key in ["notes", "fields"] {
        assert_eq!(e[key], old[key]);
    }
}
#[test]
fn create_requires_password_and_safe_uri() {
    let mut v = json!({});
    assert!(update_login(&mut v, &json!({"name":"a","password":""}), false).is_err());
    assert!(
        update_login(
            &mut v,
            &json!({"name":"a","password":"x","uri":"https://u:p@example.com"}),
            false
        )
        .is_err()
    );
    assert!(
        update_login(
            &mut v,
            &json!({"name":"a","password":"x","uri":"https://example.com"}),
            false
        )
        .is_ok()
    );
}
#[test]
fn protected_organization_deleted_and_nonlogin_items_are_denied() {
    for (key, value) in [
        ("reprompt", json!(1)),
        ("organizationId", json!("org")),
        ("deletedDate", json!("date")),
        ("type", json!(3)),
    ] {
        let mut e = entry();
        e[key] = value;
        assert!(validate_item(&e).is_err());
    }
}
#[test]
fn locked_vault_cannot_copy_or_read_item() {
    let p = json!({});
    let (mut v, c) = mocked(&p, vec![]);
    assert!(
        dispatch(
            &json!({"type":"secure_copy","action_id":format!("password:{ID}")}),
            &mut v
        )
        .is_err()
    );
    assert!(c.borrow().calls.is_empty());
}
#[test]
fn current_item_is_fetched_only_when_copy_is_activated() {
    let p = json!({});
    let (mut v, c) = mocked(&p, vec![entry()]);
    unlocked(&mut v);
    let response = dispatch(
        &json!({"type":"secure_copy","action_id":format!("password:{ID}")}),
        &mut v,
    )
    .unwrap();
    assert_eq!(response["text"], "DO_NOT_LEAK");
    assert_eq!(c.borrow().calls[0].0, vec!["get", "item", ID]);
}
#[test]
fn delete_requires_explicit_confirmation() {
    let p = json!({});
    let (mut v, c) = mocked(&p, vec![]);
    unlocked(&mut v);
    assert!(
        dispatch(
            &json!({"type":"submit","action_id":format!("delete:{ID}"),"values":{"confirm":false}}),
            &mut v
        )
        .is_err()
    );
    assert!(c.borrow().calls.is_empty());
}
#[test]
fn stale_revision_never_mutates_remote_item() {
    let p = json!({});
    let (mut v, c) = mocked(&p, vec![entry()]);
    unlocked(&mut v);
    assert!(dispatch(&json!({"type":"submit","action_id":format!("save:{ID}:stale"),"values":{"name":"Edited"}}),&mut v).is_err());
    assert_eq!(c.borrow().calls.len(), 1);
    assert_eq!(c.borrow().calls[0].0[0], "get");
}
#[test]
fn manual_lock_is_local_and_explicit() {
    let p = json!({});
    let (mut v, c) = mocked(&p, vec![]);
    unlocked(&mut v);
    let s = dispatch(&json!({"type":"view","view_id":"lock"}), &mut v).unwrap();
    assert!(v.session.is_none());
    assert_eq!(s["reset_navigation"], true);
    assert_eq!(
        item("lock", "Lock", "lock", "")["action"]["type"],
        "lock_session"
    );
    assert!(c.borrow().calls.is_empty());
}
#[test]
fn organization_membership_fails_closed() {
    let p = json!({});
    let (mut v, _) = mocked(&p, vec![json!([{"id":"org"}])]);
    unlocked(&mut v);
    assert!(v.require_personal_account().is_err());
    assert!(v.session.is_none());
}
#[test]
fn account_binding_expiry_and_clock_rollback_refuse_restore() {
    let p = json!({"auth_mode":"api","client_id":"user.synthetic","timeout_minutes":5});
    for (at, created, expires, account) in [
        (1300, 1000, 1300, None),
        (900, 1000, 1300, None),
        (1001, 1000, 1300, Some("foreign")),
    ] {
        let mut v = Vault::new(&p).unwrap();
        let state = json!({"account":account.unwrap_or(&v.account),"session":"fake","created":created,"expires":expires,"data":{}});
        v.restore(&state, at).unwrap();
        assert!(v.session.is_none());
    }
}
#[test]
fn preference_shortening_cannot_extend_restored_deadline() {
    let p = json!({"auth_mode":"api","client_id":"user.synthetic","timeout_minutes":1});
    let mut v = Vault::new(&p).unwrap();
    let state = json!({"account":v.account,"session":"fake","created":1000,"expires":1300});
    v.restore(&state, 1100).unwrap();
    assert!(v.session.is_none());
}
#[test]
fn selected_server_email_and_folder_restore_with_account_binding() {
    let p = json!({});
    let mut v = Vault::new(&p).unwrap();
    v.server = "https://vault.bitwarden.eu".into();
    let account = v.account_identity("synthetic@example.test");
    v.server = "https://vault.bitwarden.com".into();
    let state = json!({"server_url":"https://vault.bitwarden.eu","login_email":"synthetic@example.test","group":"favorites","account":account,"session":"fake","created":1000,"expires":1300});
    v.restore(&state, 1001).unwrap();
    assert!(v.session.is_some());
    assert_eq!(v.server, "https://vault.bitwarden.eu");
    assert_eq!(v.group, "favorites");
}
#[test]
fn request_without_encryption_never_creates_cli_state() {
    assert!(
        turan_bitwarden::handle(
            &json!({"type":"submit","action_id":"unlock","values":{"password":"secret"}})
        )
        .unwrap()["session"]
            .is_null()
    );
}
#[test]
fn private_files_refuse_symlinks_and_unsafe_permissions() {
    let d = private_temp();
    let target = d.path().join("target");
    fs::write(&target, "sentinel").unwrap();
    let link = d.path().join("link");
    symlink(&target, &link).unwrap();
    assert!(private_read(&link, 100).is_err());
    assert!(private_write(&link, b"secret").is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), "sentinel");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(private_read(&target, 100).is_err());
}
#[test]
fn remembered_email_is_private_and_opt_out_removes_it() {
    let d = private_temp();
    remember_at(d.path(), &json!({}), Some("test@example.test")).unwrap();
    assert_eq!(
        remember_at(d.path(), &json!({}), None).unwrap(),
        "test@example.test"
    );
    let path = d.path().join("remembered-email.json");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        json!({"email":"test@example.test"})
    );
    remember_at(d.path(), &json!({"remember_email":false}), None).unwrap();
    assert!(!path.exists());
}
#[test]
fn remembered_email_cannot_follow_symlink() {
    let d = private_temp();
    let target = d.path().join("target");
    fs::write(&target, "sentinel").unwrap();
    symlink(&target, d.path().join("remembered-email.json")).unwrap();
    assert!(remember_at(d.path(), &json!({}), None).is_err());
    assert!(remember_at(d.path(), &json!({}), Some("x@y.z")).is_err());
    assert_eq!(fs::read_to_string(target).unwrap(), "sentinel");
}
#[test]
fn cli_requires_explicit_safe_executable_and_rejects_wrappers() {
    assert!(trusted_cli("bw").is_err());
    let d = private_temp();
    let bw = d.path().join("bw");
    fs::write(&bw, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(trusted_cli(bw.to_str().unwrap()).is_err());
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(cli_command(&json!({"bw_path":bw})).is_err());
}
#[test]
fn node_interpreter_is_pinned_and_not_resolved_through_path() {
    let d = private_temp();
    let bw = d.path().join("bw");
    let node = d.path().join("node");
    fs::write(&bw, "#!/usr/bin/env node\n").unwrap();
    fs::write(&node, "native").unwrap();
    for p in [&bw, &node] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(
        cli_command(&json!({"bw_path":bw,"node_path":node})).unwrap(),
        vec![node.canonicalize().unwrap(), bw.canonicalize().unwrap()]
    );
}
#[test]
fn master_password_and_api_key_are_environment_only() {
    let p = json!({"auth_mode":"api","client_id":"user.synthetic","client_secret":"SYNTHETIC_KEY"});
    let (mut v, c) = mocked(&p, vec![json!("ok"), json!("ok")]);
    v.bw(&["login", "--apikey"], None, None).unwrap();
    v.bw(
        &["unlock", "--passwordenv", "TURAN_BW_PASSWORD", "--raw"],
        None,
        Some("SYNTHETIC_MASTER"),
    )
    .unwrap();
    for (args, _, _) in &c.borrow().calls {
        assert!(
            !args
                .iter()
                .any(|a| a == "SYNTHETIC_KEY" || a == "SYNTHETIC_MASTER")
        );
    }
    assert_eq!(c.borrow().calls[0].1["BW_CLIENTSECRET"], "SYNTHETIC_KEY");
    assert_eq!(
        c.borrow().calls[1].1["TURAN_BW_PASSWORD"],
        "SYNTHETIC_MASTER"
    );
    assert!(!c.borrow().calls[1].1.contains_key("BW_CLIENTSECRET"));
}
#[test]
fn private_transaction_directory_is_cleaned_and_state_is_memory_only() {
    let root = private_temp();
    let p = json!({"auth_mode":"api","client_id":"user.synthetic"});
    let path;
    {
        let mut v = Vault::new(&p).unwrap();
        let at = now();
        let state = SecretJson(
            json!({"account":v.account,"session":"fake","created":at-1,"expires":at+299,"data":{"accessToken":"SYNTHETIC_TOKEN"}}),
        );
        v.prepare_in(root.path(), Some(&state.to_string()), at)
            .unwrap();
        path = v.path().unwrap().to_owned();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(path.join("data.json")).unwrap().mode() & 0o777,
            0o600
        );
        for key in [
            "BW_SESSION",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "HTTP_PROXY",
            "TURAN_BW_PASSWORD",
        ] {
            assert!(!v.env.contains_key(key));
        }
        let envelope = v.outgoing().unwrap().unwrap();
        assert!(text(&envelope, "data").contains("SYNTHETIC_TOKEN"));
        assert!(envelope["ttl_seconds"].as_u64().unwrap() <= 299);
    }
    assert!(!path.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}
#[test]
fn line_protocol_is_bounded_and_keeps_auth_frame_unread() {
    let mut c = Cursor::new(b"{}\n{\"code\":\"123456\"}\n");
    assert_eq!(&*read_line(&mut c, 10).unwrap(), b"{}\n");
    assert_eq!(&*read_line(&mut c, 32).unwrap(), b"{\"code\":\"123456\"}\n");
    assert!(read_line(&mut Cursor::new(b"123456"), 3).is_err());
}
#[test]
fn wiping_recurses_into_session_json() {
    let mut v = json!({"session":"secret","data":["token",{"password":"value"}]});
    wipe(&mut v);
    assert_eq!(v, json!({"session":"","data":["",{"password":""}]}));
}

#[test]
fn native_number_preferences_accept_integral_floats_without_coercing_invalid_values() {
    for minutes in [1.0, 60.0, 61.0, 43200.0] {
        assert_eq!(
            Vault::new(&json!({"timeout_minutes":minutes}))
                .unwrap()
                .minutes,
            minutes as u64
        );
    }
    for value in [
        json!(0.0),
        json!(-1.0),
        json!(1.5),
        json!(43200.5),
        json!(43201.0),
        json!("60"),
        json!(null),
        json!(true),
    ] {
        assert!(Vault::new(&json!({"timeout_minutes":value})).is_err());
    }
}

#[test]
fn setup_guidance_never_offers_secret_inputs_or_automatic_installation() {
    for issue in [
        CliSetupIssue::CliMissing,
        CliSetupIssue::CliConfiguration,
        CliSetupIssue::NodeMissing,
        CliSetupIssue::NodeConfiguration,
        CliSetupIssue::UnsupportedWrapper,
    ] {
        let screen = cli_setup_screen(issue);
        assert_eq!(screen["type"], "detail");
        assert_eq!(screen["reset_navigation"], true);
        assert!(screen.get("fields").is_none());
        for action in screen["actions"].as_array().unwrap() {
            assert!(matches!(
                text(&action["action"], "type"),
                "open_url" | "view"
            ));
        }
    }
}
#[test]
fn missing_cli_secure_copy_still_fails_closed() {
    let root = private_temp();
    let request = json!({"type":"secure_copy","preferences":{"bw_path":root.path().join("missing")},"action_id":format!("password:{ID}"),"session":"SYNTHETIC_SESSION"});
    assert!(turan_bitwarden::handle(&request).is_err());
}
