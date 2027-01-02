# Bitwarden for Turan — 0.5.0

A native Rust client for personal password-login vaults. It connects directly to
Bitwarden's HTTPS client API. No Bitwarden CLI, Node.js or Python installation is
required. Requires **Turan 0.6.0 or later**. Older hosts reject the new security
capability fields rather than falling back. Install the compatible package from
Settings → Plugins → Discover or this repository's GitHub Releases.

## Features

- Email/master-password sign-in to Bitwarden US, EU or a configured custom HTTPS
  server. A personal API key remains optional, with its secret scoped in Keychain
  and provided only for unlock. No client ID is needed for ordinary password login.
- Authenticator, email and YubiKey OTP verification and new-device email codes use
  native masked prompts over the same live stdin pipe. CAPTCHA, SSO, unsupported
  MFA and account policies return safe guidance rather than being bypassed.
- **Remember this device for 30 days** is initially unchecked. After successful
  sign-in, Turan stores only the two-factor remember token and its random device
  identity in Keychain, scoped to installation/server/normalized email. Saved trust
  is reused automatically. It skips supported two-step challenges, never the master
  password or vault lock. The server can require verification earlier.
- **Forget Remembered Device** is available in launcher search. Select server and
  email to remove local trust. Expired/rejected tokens are removed; a rejection
  clears Keychain before waiting for MFA, including when verification is cancelled.
  Local forgetting does not revoke a token already copied to another machine.
- Search/filter logins by favorites/folder, view masked details, create, edit and
  move to Trash. Item Actions, Cmd+C protected password copying and 15-second
  reveal use Turan's existing native controls. OTP, notes and cards are not exposed.
- Edits retain encrypted notes, custom fields, TOTP, password history, passkeys,
  additional URIs and matching rules. Blank edit passwords keep the current value.
  Revision checks and `lastKnownRevisionDate` protect against stale writes.
- Remember-email defaults to enabled and stores only a nonsecret email in a private
  file. Vault timeout defaults to 60 minutes, configurable from 1 minute to 30 days.
  Activity/refresh never extends the original vault deadline.

## Security boundaries

Turan owns Keychain access, volatile session snapshots, monotonic deadlines,
generation/OS-epoch cancellation, clipboard authorization and lock/sleep observers.
Access/refresh tokens and decrypted user/item keys remain in native memory and
pipes; no CLI state, credential files or encrypted scratch image is needed by this
adapter. App exit, manual/system lock, sleep and expiry still revoke the vault.
Remembered MFA trust remains separate and cannot decrypt a vault on its own.

Every identity/API request includes the required client name/version metadata. The
version is this plugin's own version; unsupported account-encryption version gates
remain enforced. TLS certificate and hostname checks are mandatory. Redirects and inherited HTTP
proxies are disabled; credentials are sent only to the configured realm's fixed
identity/API routes. Responses and timeouts are bounded. Server diagnostics are not
forwarded to the UI. Keychain errors have no file/preferences fallback. Secrets use
zeroizing buffers where owned by this code, including Argon2 working memory; this
cannot promise complete erasure of copies in dependencies, frameworks or OS memory.

The adapter uses RustCrypto PBKDF2-SHA256/Argon2id, HKDF-expand, AES-256-CBC/PKCS7 and
HMAC-SHA256 libraries. It verifies the MAC before decrypting EncString type 2 and
supports both user-key and per-item-key encryption. It refuses legacy unauthenticated
CBC, unsupported encryption formats and unverified policies. PBKDF2 supports
5,000–2,000,000 iterations; Argon2id supports 16–256 MiB, 2–10 iterations and 1–16
lanes. Resource bounds are rejected, never silently clamped. Organization accounts,
organization/deleted/non-login items and master-password re-prompt items remain
blocked. Sync rechecks membership, account identity, security stamp and key rotation.

This is an independent integration with Bitwarden's private client protocol, not
its organization Public API or a third-party-supported SDK. Protocol changes may
require maintenance. No Bitwarden SDK source is vendored or linked. Reference:
[official clients](https://github.com/bitwarden/clients),
[API distinction](https://contributing.bitwarden.com/getting-started/server/public-api/),
[crypto interoperability vectors](https://github.com/bitwarden/sdk-internal/tree/main/crates/bitwarden-crypto).

## Build and verify

```sh
cargo test --locked --features synthetic-fixtures
sh build.sh
```

The package in `target/plugin-packages/bitwarden/` contains only the native
`turan-bitwarden` executable, manifest, README and LICENSE. `target/release-assets/`
contains the ZIP and size/SHA-256 metadata. Packaging does not publish a release.
Only the production binary is packaged; fixtures and test TLS keys are excluded.

Tests cover official PBKDF2/Argon2id/hash/key-stretch vectors, authenticated encryption,
tampering, KDF bounds, TLS rejection, redirect credential containment, body limits,
scoping/expiry, refresh deadlines, encrypted CRUD preservation and native stdin MFA.
`synthetic-fixtures` provides an explicitly selected offline API fixture only in test
builds. It never connects to real accounts. Turan's security test runner additionally
exercises native Keychain, cancellation, OS notifications and isolated pasteboards.
Real-account US/EU/custom-server sign-in and physical lock/sleep require acceptance
with a disposable test account; do not send credentials in chat.

For signed release packaging, set `TURAN_DEVELOPER_ID` to the exact Developer ID
Application identity and run `sh build.sh`. The script signs the staged executable
with hardened runtime and a secure timestamp before generating the ZIP, size and
SHA-256 metadata. Cargo's cached build outputs are not used as the signature source.
Submit the resulting ZIP to Apple notarization before publishing it.
