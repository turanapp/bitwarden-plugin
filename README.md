# Bitwarden for Turan — 0.4.1

A native Rust password-login vault plugin backed by the official Bitwarden
Password Manager CLI. No Python interpreter, Python modules or Python build and
test scripts are required. No custom vault cryptography is implemented.

Requires **Turan 0.5.0 or later** and the official Bitwarden CLI. Older Turan
versions reject this manifest rather than running a less protected fallback.
Install the compatible stable plugin package through **Settings → Plugins → Discover**
or from this repository's GitHub Releases.

## Build and install

Install Rust for development and build on the target Mac:

```sh
cargo test --locked --features synthetic-fixtures
sh build.sh
```

The build creates `target/plugin-packages/bitwarden/`, containing the native
`turan-bitwarden` executable, manifest, README and license. Release ZIP and
`turan-release.json` metadata, including computed size/SHA-256, are written to
`target/release-assets/`. The synthetic CLI and packaging executable are excluded
from the plugin package. Building or packaging never publishes artifacts.

Copy the package contents to
`~/Library/Application Support/Turan/plugins/bitwarden-plugin/`, reload plugins
in Turan Settings, and enable Bitwarden. End users need neither Rust nor Python.
The native executable must match the Mac's architecture. Intel packages must be
built and tested on Intel before being advertised.

When the CLI is missing, opening the vault shows an installation guide and a
**Check Again** action before asking for credentials. Missing Node.js and invalid
or unsafe executable paths get separate setup instructions. No software is
installed automatically, and retry rechecks the paths without restarting Turan.

Install the official [Bitwarden CLI](https://bitwarden.com/help/cli/). The default
CLI path is `/opt/homebrew/bin/bw`; Intel Homebrew commonly uses
`/usr/local/bin/bw`. Set absolute CLI and Node paths in plugin settings. A Node
distribution requires Node and its direct JS entrypoint; an official standalone
CLI does not require Node. No interpreter is resolved from PATH. Shell wrappers
are refused. Ownership/mode checks do not authenticate the publisher; obtain the
CLI from Bitwarden's official sources.

## Features

- Open **Bitwarden Vault** (`bw-vault`), choose US/EU or the custom HTTPS server
  configured in settings, then sign in using email and master password.
- No client ID or manually obtained token is required for password login.
  Personal API key login remains an optional mode; the host keeps its scoped
  API secret in macOS Keychain and supplies it only when unlocking.
- Authenticator app, email and YubiKey OTP methods are supported. Native masked
  verification fields send MFA/new-device codes to the same live CLI process
  through stdin. CAPTCHA and extra provider challenges are reported, not bypassed.
  The official CLI does not support remembering the MFA device.
- Search personal login items; filter by favorites/folder; retain the filter.
  New Login, Lock Vault and Sync Vault are action rows, separate from passwords.
- View aligned username/masked-password/website fields, create/edit logins, move
  them to Trash with confirmation, or open an HTTP(S) website.
- Item Actions menus, Cmd+C protected password copying and a 15-second reveal
  use the host's existing secure actions. Passwords are fetched on activation,
  never embedded in list/form defaults. OTP/notes/cards remain outside the UI.
- Edits preserve unmanaged notes, custom fields, TOTP, additional URIs and URI
  matching rules. Blank edit passwords preserve the existing value. Revision
  checks reject stale edits. Organization, deleted/non-login and re-prompt
  protected items are refused; accounts with organization memberships are refused
  because the adapter cannot verify enterprise policy.
- Remember email defaults to enabled; only the email is stored in a private
  plugin-data file. Turning it off removes the saved email on the next login UI
  invocation. Email storage is separate from all authentication state.
- Lock timeout defaults to **60 minutes**, configurable from 1 to 43200 minutes
  (30 days), independent of other Bitwarden clients. Activity never extends the
  original deadline. Closing the launcher preserves it until its deadline;
  app exit, manual lock, Cmd+Shift+L and system lock/sleep revoke the vault session.

## Security boundaries

The native host owns Keychain access, volatile sessions, generation/OS-epoch
revocation, monotonic deadlines, clipboard ownership/expiry and lock observers.
This plugin never stores vault sessions or master passwords in Keychain or in
preferences. Session snapshots, including tokens and CLI data, travel only through
host-managed pipes and native memory. Existing sessions may require a fresh login
when changing implementation; there is no import of persistent login state.

Each request validates the host's private, actually mounted encrypted scratch
filesystem. Missing encryption, unsafe permissions, symlinks and unavailable
storage fail closed; there is no plaintext fallback. All CLI HOME/TMP/cache and
file-backed state live inside a fresh `turan-bw-` directory on that filesystem.
The host can reuse its empty encrypted mount; per-request CLI data is removed
before reuse. Existing EOF/deadline guardians handle interruption and host death.

CLI commands use explicit executable paths, a cleared environment and bounded
nonblocking pipes/timeouts. Passwords/API keys/session keys use the official CLI's
environment mechanisms; email and MFA codes use stdin. Create/edit payloads use
stdin, never argv (base64 is transport encoding, not encryption). CLI output,
errors and panic text are not forwarded. Secret request/response/state buffers
are wrapped for recursive zeroization; this is best-effort memory hygiene, not
protection against a compromised user/root account or memory dumps.

Restored sessions sync and recheck organization membership. Cancellation of a
manifest-declared read-only operation preserves only the existing host snapshot;
errors or cancellation of authentication/mutations fail closed. The remember-email
file uses private permissions, no-follow reads and atomic replacement. Clipboard
secrets remain under the native host's existing concealed/transient markers and
independent cleanup helper; no automatic remote credential paste is performed.

## Tests

```sh
cargo test --locked --features synthetic-fixtures
TURAN_BITWARDEN_TEST_DIR="$PWD" sh ../../turan/scripts/test-bitwarden-security.sh
```

Run the host script from its actual checkout location if the repositories are not
siblings. The script compiles both Rust executables and runs host unit/GPUI and
real macOS encryption, scoped Keychain, protected pasteboard, process-death,
interactive verification, revocation and complete synthetic vault protocol tests.
All fixtures use disposable synthetic data, never a real Bitwarden account.

Before production release, verify an official CLI build with a dedicated account
against US/EU and the supported self-hosted version, and physically lock/sleep the
Mac with the signed application. Automated tests are not an independent audit.
