use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use turan_bitwarden::{
    crypto,
    http::{self, Reply, Transport},
    screens,
    security::*,
    vault::*,
};
const ID: &str = "12345678-1234-1234-1234-123456789012";
#[derive(Default)]
struct State {
    responses: VecDeque<(u16, Value)>,
    calls: Vec<(String, String, Option<String>, Value)>,
}
struct Mock(Rc<RefCell<State>>);
impl Transport for Mock {
    fn send(
        &mut self,
        method: &str,
        url: &str,
        bearer: Option<&str>,
        kind: &str,
        body: &[u8],
        _: &str,
    ) -> Result<Reply> {
        let mut s = self.0.borrow_mut();
        let v = if kind == "application/x-www-form-urlencoded" {
            json!(
                url::form_urlencoded::parse(body)
                    .into_owned()
                    .collect::<std::collections::BTreeMap<_, _>>()
            )
        } else {
            serde_json::from_slice(body).unwrap_or(Value::Null)
        };
        s.calls
            .push((method.into(), url.into(), bearer.map(str::to_owned), v));
        let (status, data) = s.responses.pop_front().ok_or("Unexpected request.")?;
        Ok(Reply {
            status,
            data: SecretJson(data),
        })
    }
}
fn mock<'a>(p: &'a Value, responses: Vec<(u16, Value)>) -> (Vault<'a>, Rc<RefCell<State>>) {
    let state = Rc::new(RefCell::new(State {
        responses: responses.into(),
        ..Default::default()
    }));
    let mut v = Vault::new(p).unwrap();
    v.transport = Box::new(Mock(state.clone()));
    (v, state)
}
fn unlocked(v: &mut Vault<'_>) {
    v.session = Some(zeroize::Zeroizing::new("direct-v1".into()));
    v.created = now();
    v.expires = now() + 300;
    v.email = "test@example.test".into();
    v.account = v.account_identity(&v.email);
    v.state = SecretJson(
        json!({"access":"access","refresh":"refresh","access_expires":now()+3600,"key":B64.encode([42;64]),"device":"12345678-1234-4234-8234-123456789012","security_stamp":"stamp","wrapped_key":"wrapped"}),
    );
}
fn item() -> Value {
    let key = [42; 64];
    json!({"id":ID,"type":1,"revisionDate":"revision-one","name":crypto::encrypt(b"Example",&key).unwrap(),"login":{"username":crypto::encrypt(b"user",&key).unwrap(),"password":crypto::encrypt(b"PASSWORD",&key).unwrap(),"totp":"opaque-totp","uris":[{"uri":crypto::encrypt(b"https://example.test",&key).unwrap(),"match":1},{"uri":"opaque-secondary","match":0}]},"notes":"opaque-notes","fields":[{"value":"opaque-hidden"}],"passwordHistory":[{"password":"opaque-history"}]})
}
fn sync() -> Value {
    json!({"profile":{"email":"test@example.test","organizations":[],"securityStamp":"stamp","key":"wrapped"},"ciphers":[],"folders":[]})
}
#[test]
fn official_password_hash_vectors() {
    let k = crypto::master(
        "asdfasdf",
        " TEST@bitwarden.com ",
        &json!({"kdf":0,"kdfIterations":100000}),
    )
    .unwrap();
    assert_eq!(
        crypto::password_hash(&k, "asdfasdf").as_str(),
        "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw="
    );
    let k = crypto::master(
        "asdfasdf",
        "test_salt",
        &json!({"kdf":1,"kdfIterations":4,"kdfMemory":32,"kdfParallelism":2}),
    )
    .unwrap();
    assert_eq!(
        crypto::password_hash(&k, "asdfasdf").as_str(),
        "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ="
    );
}
#[test]
fn authenticated_encryption_rejects_tampering_wrong_keys_and_downgrades() {
    let key = [42; 64];
    let a = crypto::encrypt(b"secret", &key).unwrap();
    let b = crypto::encrypt(b"secret", &key).unwrap();
    assert_ne!(a, b);
    assert_eq!(crypto::decrypt(&a, &key).unwrap().as_slice(), b"secret");
    assert!(crypto::decrypt(&a, &[1; 64]).is_err());
    for part in 0..3 {
        let mut parts: Vec<_> = a[2..].split('|').map(str::to_owned).collect();
        let mut bytes = B64.decode(&parts[part]).unwrap();
        bytes[0] ^= 1;
        parts[part] = B64.encode(bytes);
        assert!(crypto::decrypt(&format!("2.{}", parts.join("|")), &key).is_err());
    }
    for s in ["0.a|b", "2.a|b", "2.a|b|c", "6.a", "2.||"] {
        assert!(crypto::decrypt(s, &key).is_err());
    }
}
#[test]
fn kdf_resources_are_bounded_before_allocation() {
    for v in [
        json!({"kdf":0,"kdfIterations":4999}),
        json!({"kdf":0,"kdfIterations":u64::MAX}),
        json!({"kdf":1,"kdfIterations":4,"kdfMemory":u64::MAX,"kdfParallelism":2}),
        json!({"kdf":2,"kdfIterations":5000}),
    ] {
        assert!(crypto::master("p", "e", &v).is_err());
    }
}
#[test]
fn exact_endpoints_and_bounded_errors() {
    assert_eq!(
        http::endpoints("https://vault.bitwarden.eu").unwrap().0,
        "https://identity.bitwarden.eu"
    );
    assert_eq!(
        http::endpoints("https://vault.bitwarden.com").unwrap().1,
        "https://api.bitwarden.com"
    );
    assert_eq!(
        http::endpoints("https://custom.example/base").unwrap().0,
        "https://custom.example/base/identity"
    );
    assert!(http::endpoints("http://custom.example").is_err());
    for status in [301, 400, 401, 403, 409, 429, 500] {
        let error = http::accepted(Reply {
            status,
            data: SecretJson(json!({"message":"NEVER_FORWARD_SECRET"})),
        })
        .err()
        .unwrap();
        assert!(!error.contains("NEVER_FORWARD_SECRET"));
    }
}
#[test]
fn token_form_escapes_credentials() {
    let b = http::form(&json!({"password":"a&=+☃"})).unwrap();
    let v: Vec<_> = url::form_urlencoded::parse(b.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(v[0], ("password".into(), "a&=+☃".into()));
}
#[test]
fn snapshot_binding_deadline_and_rollback_fail_closed() {
    let p = json!({"timeout_minutes":5});
    let mut v = Vault::new(&p).unwrap();
    unlocked(&mut v);
    let out = v.outgoing().unwrap().unwrap();
    let state: Value = serde_json::from_str(text(&out, "data")).unwrap();
    let mut restored = Vault::new(&p).unwrap();
    restored.restore(&state, now()).unwrap();
    assert_eq!(restored.expires, v.expires);
    for (kind, value) in [
        ("account", json!("foreign")),
        ("server_url", json!("https://unconfigured.example")),
        ("expires", json!(now() - 1)),
        ("created", json!(now() + 10)),
        ("version", json!(0)),
    ] {
        let mut s = state.clone();
        s[kind] = value;
        assert!(Vault::new(&p).unwrap().restore(&s, now()).is_err());
    }
    let p = json!({"timeout_minutes":1});
    let mut s = state;
    s["created"] = json!(now() - 61);
    assert!(Vault::new(&p).unwrap().restore(&s, now()).is_err());
}
#[test]
fn secure_copy_fetches_current_cipher_and_never_embeds_password_in_detail() {
    let p = json!({});
    let mut raw = item();
    raw["login"]["uris"].as_array_mut().unwrap().pop();
    let (mut v, s) = mock(&p, vec![(200, raw.clone()), (200, raw)]);
    unlocked(&mut v);
    let detail = v.get(ID).unwrap();
    assert!(detail["login"]["password"].is_null());
    assert!(
        !screens::detail(&detail, ID)
            .to_string()
            .contains("PASSWORD")
    );
    assert_eq!(v.secret(ID, "password").unwrap().as_str(), "PASSWORD");
    assert_eq!(
        s.borrow().calls[1].1,
        "https://api.bitwarden.com/ciphers/12345678-1234-1234-1234-123456789012"
    );
}
#[test]
fn organizations_security_stamp_and_key_rotation_revoke_access() {
    let p = json!({});
    for (k, value) in [
        ("organizations", json!([{"id":"org"}])),
        ("securityStamp", json!("changed")),
        ("key", json!("changed")),
        ("usesKeyConnector", json!(true)),
        ("email", json!("other@example.test")),
    ] {
        let mut data = sync();
        data["profile"][k] = value;
        let (mut v, _) = mock(&p, vec![(200, data)]);
        unlocked(&mut v);
        assert!(v.sync_check().is_err());
    }
}
#[test]
fn delete_requires_confirmation_and_uses_soft_trash_endpoint() {
    let p = json!({});
    let (mut v, s) = mock(&p, vec![(200, item()), (204, json!({})), (200, sync())]);
    unlocked(&mut v);
    assert!(
        screens::dispatch(
            &json!({"type":"submit","action_id":format!("delete:{ID}"),"values":{"confirm":false}}),
            &mut v
        )
        .is_err()
    );
    assert!(s.borrow().calls.is_empty());
    v.trash(ID).unwrap();
    assert_eq!(s.borrow().calls[1].0, "PUT");
    assert!(
        s.borrow().calls[1]
            .1
            .ends_with(&format!("/ciphers/{ID}/delete"))
    );
}
#[test]
fn stale_revision_does_not_write() {
    let p = json!({});
    let (mut v, s) = mock(&p, vec![(200, item())]);
    unlocked(&mut v);
    assert!(
        v.save(
            &json!({"_expected_revision":"wrong","name":"Changed"}),
            Some(ID),
            None
        )
        .is_err()
    );
    assert_eq!(s.borrow().calls.len(), 1);
}
#[test]
fn encrypted_edits_preserve_unmanaged_fields_and_blank_password() {
    let p = json!({});
    let mut raw = item();
    raw["login"]["uris"][1]["uri"] =
        json!(crypto::encrypt(b"https://secondary.test", &[42; 64]).unwrap());
    let (mut v, s) = mock(
        &p,
        vec![(200, raw.clone()), (200, json!({})), (200, sync())],
    );
    unlocked(&mut v);
    v.save(&json!({"name":"Changed","username":"new","password":"","uri":"https://new.test","favorite":true}),Some(ID),None).unwrap();
    let calls = &s.borrow().calls;
    let body = &calls[1].3;
    for k in ["notes", "fields", "passwordHistory"] {
        assert_eq!(body[k], raw[k]);
    }
    assert_eq!(body["login"]["password"], raw["login"]["password"]);
    assert_eq!(body["login"]["totp"], raw["login"]["totp"]);
    assert_eq!(body["login"]["uris"][1], raw["login"]["uris"][1]);
    assert_eq!(body["login"]["uris"][0]["match"], 1);
    assert_eq!(body["lastKnownRevisionDate"], "revision-one");
    assert_eq!(
        crypto::string(text(body, "name"), &[42; 64])
            .unwrap()
            .as_str(),
        "Changed"
    );
    assert!(!body.to_string().contains("Changed"));
}
#[test]
fn item_key_is_used_instead_of_user_key() {
    let p = json!({});
    let mut v = Vault::new(&p).unwrap();
    unlocked(&mut v);
    let mut raw = item();
    let item_key = [87; 64];
    raw["key"] = json!(crypto::encrypt(&item_key, &[42; 64]).unwrap());
    raw["login"]["password"] = json!(crypto::encrypt(b"per-item", &item_key).unwrap());
    assert_eq!(*v.key_for(&raw).unwrap(), item_key);
    assert_eq!(
        crypto::string(text(&raw["login"], "password"), &v.key_for(&raw).unwrap())
            .unwrap()
            .as_str(),
        "per-item"
    );
}
#[test]
fn refresh_cannot_extend_vault_deadline() {
    let p = json!({});
    let (mut v, s) = mock(
        &p,
        vec![
            (
                200,
                json!({"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}),
            ),
            (200, sync()),
        ],
    );
    unlocked(&mut v);
    v.state["access_expires"] = json!(now());
    let expires = v.expires;
    v.sync_check().unwrap();
    assert_eq!(v.expires, expires);
    assert!(s.borrow().calls[0].1.ends_with("/connect/token"));
    assert_eq!(s.borrow().calls[1].2.as_deref(), Some("new-access"));
}
#[test]
fn locked_requests_never_use_network() {
    let p = json!({});
    let (mut v, s) = mock(&p, vec![]);
    assert!(v.get(ID).is_err());
    assert!(v.secret(ID, "password").is_err());
    assert!(s.borrow().calls.is_empty());
}

// Interoperability vector: bitwarden/sdk-internal keys/utils.rs::test_stretch_kdf_key.
#[test]
fn official_key_stretch_vector() {
    let key = [
        31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167,
        254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
    ];
    assert_eq!(
        crypto::stretch(&key).unwrap().as_slice(),
        &[
            111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134,
            120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96, 221, 127, 206, 234,
            101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127, 166, 209, 247, 194, 87,
            232, 26, 48, 85, 193, 249, 179, 155
        ]
    );
}

#[test]
fn personal_api_key_login_uses_scoped_secret_and_local_password_decryption() {
    let p = json!({"auth_mode":"api","client_id":"user.synthetic","client_secret":"SYNTHETIC_API_SECRET"});
    let kdf = json!({"kdf":0,"kdfIterations":5000});
    let master = crypto::master("master", "test@example.test", &kdf).unwrap();
    let wrapped = crypto::encrypt(&[42; 64], &crypto::stretch(&master).unwrap()).unwrap();
    let profile = json!({"id":"synthetic","email":"test@example.test","organizations":[],"securityStamp":"stamp","key":wrapped});
    let synced = json!({"profile":profile,"ciphers":[],"folders":[]});
    let (mut v, s) = mock(
        &p,
        vec![
            (200, json!({"access_token":"access","expires_in":3600})),
            (200, profile),
            (200, kdf),
            (200, synced),
        ],
    );
    v.unlock(&json!({"password":"master"})).unwrap();
    assert!(v.session.is_some());
    assert_eq!(v.email, "test@example.test");
    let calls = &s.borrow().calls;
    assert_eq!(calls[0].3["grant_type"], "client_credentials");
    assert_eq!(calls[0].3["client_secret"], "SYNTHETIC_API_SECRET");
    assert!(identifier(calls[0].3["deviceIdentifier"].as_str().unwrap()).is_ok());
    for call in &calls[1..] {
        assert!(!call.3.to_string().contains("SYNTHETIC_API_SECRET"));
    }
    let outgoing = v.outgoing().unwrap().unwrap();
    assert!(!outgoing.to_string().contains("SYNTHETIC_API_SECRET"));
    assert!(!outgoing.to_string().contains("master"));
}
#[test]
fn personal_api_key_cannot_unlock_a_different_account() {
    let p = json!({"auth_mode":"api","client_id":"user.expected","client_secret":"SYNTHETIC_API_SECRET"});
    let (mut v, s) = mock(
        &p,
        vec![
            (200, json!({"access_token":"access","expires_in":3600})),
            (
                200,
                json!({"id":"different","email":"test@example.test","organizations":[]}),
            ),
        ],
    );
    assert!(v.unlock(&json!({"password":"master"})).is_err());
    assert_eq!(s.borrow().calls.len(), 2);
}

#[test]
fn prelogin_supports_current_settings_and_legacy_only_on_missing_route() {
    for modern in [true, false] {
        let p = json!({});
        let kdf = json!({"kdf":0,"kdfIterations":5000});
        let master = crypto::master("master", "test@example.test", &kdf).unwrap();
        let wrapped = crypto::encrypt(&[42; 64], &crypto::stretch(&master).unwrap()).unwrap();
        let mut replies = if modern {
            vec![(
                200,
                json!({"kdfSettings":{"kdfType":0,"iterations":5000},"salt":"test@example.test"}),
            )]
        } else {
            vec![(404, json!({})), (200, kdf)]
        };
        replies.push((200,json!({"access_token":"access","refresh_token":"refresh","expires_in":3600,"key":wrapped})));
        replies.push((200,json!({"profile":{"email":"test@example.test","organizations":[],"securityStamp":"stamp","key":wrapped},"ciphers":[],"folders":[]})));
        let (mut v, s) = mock(&p, replies);
        v.device = SecretJson(json!({"id":ID}));
        v.unlock(&json!({"email":"test@example.test","password":"master"}))
            .unwrap();
        assert!(
            s.borrow().calls[0]
                .1
                .ends_with("/accounts/prelogin/password")
        );
        if !modern {
            assert!(s.borrow().calls[1].1.ends_with("/accounts/prelogin"));
        }
    }
    let p = json!({});
    let (mut v, s) = mock(&p, vec![(403, json!({}))]);
    v.device = SecretJson(json!({"id":ID}));
    assert!(
        v.unlock(&json!({"email":"test@example.test","password":"master"}))
            .is_err()
    );
    assert_eq!(s.borrow().calls.len(), 1);
}
#[test]
fn supplied_password_salt_matches_official_client_normalization() {
    let kdf = json!({"kdf":0,"kdfIterations":5000,"salt":"CaseSensitiveSalt"});
    let a = crypto::master("master", "first@example.test", &kdf).unwrap();
    let b = crypto::master("master", "second@example.test", &kdf).unwrap();
    assert_eq!(a, b);
    let c = crypto::master(
        "master",
        "first@example.test",
        &json!({"kdf":0,"kdfIterations":5000,"salt":"casesensitivesalt"}),
    )
    .unwrap();
    assert_eq!(a, c);
}
