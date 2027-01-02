//! Authentication protocol classification. Never forward server diagnostics or identifiers.
use crate::security::{text, truth};
use serde_json::Value;
fn matches_message(s: &str, expected: &str) -> bool {
    s.trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(expected)
}
pub fn device_verification(v: &Value) -> bool {
    [
        text(&v["errorModel"], "message"),
        text(v, "error_description"),
        text(v, "error"),
    ]
    .iter()
    .any(|s| {
        matches_message(s, "new device verification required")
            || matches_message(s, "new_device_otp_required")
    })
}
pub fn captcha(v: &Value) -> bool {
    ["hCaptcha_SiteKey", "hCaptchaSiteKey", "captchaSiteKey"]
        .iter()
        .any(|k| truth(v, k))
        || [
            text(&v["errorModel"], "message"),
            text(v, "error_description"),
            text(v, "error"),
        ]
        .iter()
        .any(|s| matches_message(s, "captcha required") || matches_message(s, "captcha_required"))
}
pub fn providers_present(v: &Value) -> bool {
    v["twoFactorProviders2"]
        .as_object()
        .is_some_and(|m| !m.is_empty())
        || v["twoFactorProviders"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
}
pub fn provider_available(v: &Value, method: &str) -> bool {
    let Ok(provider) = method.parse::<u64>() else {
        return false;
    };
    v["twoFactorProviders2"]
        .as_object()
        .is_some_and(|m| m.contains_key(method))
        || v["twoFactorProviders"].as_array().is_some_and(|a| {
            a.iter()
                .any(|n| n.as_str() == Some(method) || n.as_u64() == Some(provider))
        })
}
pub fn failure(v: &Value) -> &'static str {
    if truth(v, "ssoOrganizationIdentifier") || truth(v, "ssoRequired") {
        return "This account requires SSO. Use the official Bitwarden client. [BW-AUTH-SSO]";
    }
    if truth(v, "forcePasswordReset") || v["masterPasswordPolicy"]["enforceOnLogin"] == true {
        return "Bitwarden requires an account policy check in its official client. [BW-AUTH-POLICY]";
    }
    match text(v, "error") {
        "version_header_missing" => {
            "Bitwarden requires client version metadata. Update the plugin. [BW-AUTH-VERSION-HEADER]"
        }
        "invalid_client_version" => {
            "This account's encryption requires a supported newer client. Use the official Bitwarden client. [BW-AUTH-ENCRYPTION-VERSION]"
        }
        "invalid_client" | "unauthorized_client" => {
            "Bitwarden rejected this client's authentication request. [BW-AUTH-CLIENT]"
        }
        "invalid_request" => "Bitwarden rejected the sign-in request format. [BW-AUTH-REQUEST]",
        "invalid_scope" => {
            "Bitwarden rejected this client's requested access scope. [BW-AUTH-SCOPE]"
        }
        "invalid_grant"
            if matches!(
                text(v, "error_description"),
                "invalid_username_or_password" | "invalid_password"
            ) =>
        {
            "Bitwarden could not verify the email/master password for the selected server. [BW-AUTH-CREDENTIALS]"
        }
        "invalid_grant" => "Bitwarden rejected authentication before verification. [BW-AUTH-GRANT]",
        _ => "Bitwarden returned an unrecognized authentication response. [BW-AUTH-UNKNOWN]",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn fixed_challenge_variants_are_supported_without_forwarding_text() {
        for v in [
            json!({"errorModel":{"message":"new device verification required"}}),
            json!({"errorModel":{"message":"New device verification required."}}),
            json!({"error_description":"new_device_otp_required"}),
        ] {
            assert!(device_verification(&v));
        }
        for v in [
            json!({"hCaptcha_SiteKey":"public-site-key"}),
            json!({"errorModel":{"message":"Captcha required."}}),
            json!({"error_description":"captcha_required"}),
        ] {
            assert!(captcha(&v));
        }
        for v in [
            json!({"twoFactorProviders2":{"0":null}}),
            json!({"twoFactorProviders":[0,1]}),
            json!({"twoFactorProviders":["0"]}),
        ] {
            assert!(providers_present(&v));
            assert!(provider_available(&v, "0"));
            assert!(!provider_available(&v, "3"));
        }
    }
    #[test]
    fn errors_are_static_and_never_echo_server_data() {
        for error in [
            "invalid_grant",
            "invalid_client",
            "invalid_request",
            "invalid_scope",
            "version_header_missing",
            "invalid_client_version",
            "SECRET_DIAGNOSTIC",
        ] {
            let v = json!({"error":error,"error_description":"SECRET_DIAGNOSTIC","errorModel":{"message":"SECRET_DIAGNOSTIC"},"access_token":"SECRET_DIAGNOSTIC"});
            assert!(!failure(&v).contains("SECRET_DIAGNOSTIC"));
        }
        assert!(failure(&json!({"error":"version_header_missing","error_description":"No client version header found"})).contains("BW-AUTH-VERSION-HEADER"));
        assert!(
            failure(&json!({"error":"invalid_client_version"}))
                .contains("BW-AUTH-ENCRYPTION-VERSION")
        );
        assert!(
            failure(
                &json!({"error":"invalid_grant","error_description":"invalid_username_or_password"})
            )
            .contains("BW-AUTH-CREDENTIALS")
        );
    }
}
