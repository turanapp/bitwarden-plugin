use serde_json::{Value, json};
use std::{
    fs,
    io::Cursor,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
};
use turan_bitwarden::{screens::*, security::*, vault::*};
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
