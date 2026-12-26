# Bitwarden for Turan — 0.3.4

A password-login vault UI backed by the official Bitwarden Password Manager CLI.
Requires the accompanying Turan host changes: volatile sessions, encrypted scratch,
lifecycle guards, scoped Keychain credentials and protected password inputs.
An older host rejects this manifest instead of running a less protected fallback.
The required host support is in Turan development commit `2c61370`; the published
v0.4.0 app does not include it. This plugin is source-only until a compatible
Turan release and verified plugin release packages are published.

## Setup

1. Install the official [`bw` CLI](https://bitwarden.com/help/cli/) and macOS's
   `/usr/bin/python3` (Command Line Tools). Python runs with `-I -B`: isolated
   imports/environment and no bytecode cache beside the plugin.
2. Copy this folder to `~/Library/Application Support/Turan/plugins/bitwarden-plugin/`.
   Reload plugins in Turan Settings and enable Bitwarden.
3. Open **Bitwarden Vault** (`bw-vault`). The default method is **Email and master
   password**: select Bitwarden US/EU, enter your email and master password locally,
   and press Sign In. **No client ID, API key or manually obtained access token is
   required for normal password login.**
4. If prompted, enter the two-step login code or new-device email verification
   code in Turan's masked verification field. The same official CLI process stays
   alive while awaiting the code. It is sent through stdin, never argv, settings
   or logs; the master password is not requested a second time for that challenge.
   Escape, system lock/sleep or the bounded sign-in timeout cancels the flow.
5. If necessary, configure the CLI's absolute path in Settings. The default is
   `/opt/homebrew/bin/bw`; Intel Homebrew commonly uses `/usr/local/bin/bw`. Node
   distributions need an explicit absolute Node path too. No runtime is resolved
   from PATH; shell wrappers are refused. Use the direct Node entrypoint or the
   official standalone executable. Executables must have safe ownership/modes.
   These checks do not authenticate the publisher: use Bitwarden's official source.

**Optional API-key login:** Select Personal API key in plugin preferences and set
its client ID/secret, then unlock with the master password in Turan. This is an
alternative for workflows or authentication challenges that require it, not a
requirement imposed on all accounts. Bitwarden may request an additional API-key
challenge for some automated/new-device sign-ins; the adapter reports that without
bypassing the provider's checks. API credentials are bound to server URL/client ID
in native Keychain storage. No manually copied access token is needed.
Defaults: `https://vault.bitwarden.com`, one hour after unlock. EU accounts can
use `https://vault.bitwarden.eu`; self-hosted instances can use a custom HTTPS URL
with a valid trusted certificate. TLS verification is never disabled. Changing
server or client ID drops optional saved API credentials; re-enter them to use
API-key authentication for the new scope. Previous credentials are
not silently sent to the new endpoint. Whitespace/backslash/embedded credentials,
query parameters and fragments are refused in server URLs.

Upgrade from 0.1.0: re-enter the API secret once. The host removes old unscoped
Bitwarden API credentials and the Python prototype's persistent session records.
Cleanup/Keychain failure keeps sensitive access disabled. Other plugins' keys and
new scoped Bitwarden keys are unaffected.

## Use

- Search above the result list and press Enter. Folder and Favorites filters sit
  beneath it; filter changes invalidate old results until the next submission.
- Up/Down selects a login. Enter shows its detail; **⌘K** opens its action menu.
- Copy Password/Username fetches the current item only on explicit activation.
  Details mask passwords. Reveal displays one for up to 15 seconds, bounded by
  the session lifetime.
- New Login creates a personal login. Edit changes name, username, password,
  first website and favorite. An empty edit password keeps the current one.
  Other URIs/matching rules, notes, TOTP, custom fields and attachments are preserved.
  Revision mismatches require reopening the item; server conflicts remain the
  official CLI's responsibility.
- Move to Trash requires confirmation; there is no permanent purge action.
- Lock Vault or **⌘⇧L** immediately revokes the local session, clears revealed
  content and clears Turan's owned secret clipboard entry. The shortcut works
  during a pending operation. Closing the plugin also locks it.
- Up to 47 matching logins are shown per search, with a refinement hint for larger
  result sets. Sync Vault refreshes the remote vault. Restored sessions also sync
  before use so changed permissions or re-prompt flags are rechecked.

Vault OTP, cards, notes, identity and attachment interfaces, generators, SSO,
biometric login and passkey login are outside this release. Login verification
supports the official CLI methods: authenticator, email and YubiKey OTP; this is
separate from displaying/generating vault OTP entries. Items requiring master-password
re-prompt are refused instead of bypassing their prompt.

## Security behavior

- Master passwords are masked transient inputs. They have no defaults or saved
  preference. Sending/leaving a form replaces the input entity, so its prior undo
  history is not available in the replacement field. Copy/Cut actions are blocked
  on password/API-secret fields, including context-menu action dispatch.
- Optional API secrets are retrieved from Keychain only during explicit unlock. They are
  not passed to listing/detail/copy processes or retained in the session snapshot.
- Session keys, CLI authentication tokens and the CLI snapshot exist only in
  Turan's process memory between requests. They are **not** persisted in Keychain
  or SQLite. Native retained buffers are zeroized on release. Closing the app or
  plugin requires a new unlock; there is no persistent remembered master password.
- Every CLI invocation needing state runs on a private macOS encrypted disk image
  (AES-256, random per-invocation key through stdin). The key is never persisted.
  Directory and mount permissions are 0700; the container is 0600. HOME, TMPDIR and
  cache paths for the CLI point inside the encrypted workspace. There is no
  fallback to ordinary temporary files when encryption cannot be established.
- A separate invocation of the native Turan executable watches the parent's pipe.
  It detaches/removes the encrypted mount on EOF, including host SIGKILL. The main
  process monitors it and cancels vault work if the guard dies. Startup cleans
  abandoned mounts and old plaintext scratch before enabling sensitive access.
  This is a bounded lifecycle helper, not a registered background service.
- The lock deadline is absolute from unlock, configurable from 1–43200 minutes (up to 30 days).
  Activity never extends it. Native monotonic deadlines also prevent a wall-clock
  rollback from extending the session. macOS lock, sleep and session-change
  notifications invalidate sessions and in-flight work; stale responses and queued
  unlocks cannot restore a revoked session. Errors/cancellation fail closed.
- Bitwarden timeout settings are [client specific](https://bitwarden.com/help/vault-timeout/).
  The extension cannot synchronize another client's timeout through this CLI API.
  **Accounts with organization memberships are refused entirely**, including their
  personal items, because this adapter does not implement enterprise policy
  enforcement. It never silently ignores such policies. Use the official client.
- Secret clipboard entries are marked concealed/transient before text is made
  available. Turan history ignores them. An independent cleaner starts before
  publishing text and receives only ownership metadata, never the secret. It
  clears on EOF/app death or within 30 seconds/the earlier session deadline. A
  unique ownership type and change counter protect newer clipboard content.
  Lock/navigation and normal app exit clear the owned entry immediately as well.
- CLI commands use literal argument arrays; item JSON goes through stdin. Session
  keys, master passwords and API secrets do not enter argv. The master password
  uses the CLI's documented password-environment mechanism for unlock only.
  Inherited proxies, loader, Bitwarden, Node and Python overrides are not forwarded
  to the CLI. CLI diagnostics and secret-bearing request failures are not echoed.

A mounted image and an unlocked process still expose data to code running as that
user. System clipboard contents remain readable to applications with access;
concealed/transient markers are advisory outside Turan. No implementation can
protect a vault from a compromised user/root account, a malicious trusted plugin,
modified CLI/interpreter, OS memory dump or simultaneous destruction of all
cleanup processes. Disk encryption is not a promise of forensic secure erasure.

## Tests and release checks

Plugin checks, with synthetic data and a mocked OS workspace boundary:

```sh
python3 -B -m unittest discover -s . -v
```

The host's `docs/bitwarden-security.md` records the unit, GPUI and real macOS
integration tests, including real encryption, Keychain, clipboard, SIGKILL cleanup
and a complete synthetic CLI protocol round trip. No real Bitwarden account or
production vault is used in these tests.

Before a production release, use a dedicated test account to verify the current
published CLI against Bitwarden US/EU and the supported self-hosted version, and
physically lock/sleep the Mac with the packaged, signed app. Independent security
review has not been performed. Passing automated tests is not a security audit.

Closing the launcher preserves the session until its original deadline. App exit, manual lock and system lock/sleep still lock it. Remember email is enabled by default; only the email is stored in a private plugin-data file. Disable it in settings to remove the saved address on the next plugin invocation.


0.3.2: Compact header filters and action triggers, action/password row labels,
persistent folder selection, and reusable empty encrypted scratch mounts. A
cancelled read-only view/search keeps the existing session and original deadline;
authentication/mutation cancellation still locks it. Every restored session still
syncs and checks organization membership. Favicon bytes are not provided by this
CLI response, so the UI uses a local lock icon without contacting third-party icon
services with vault domains.
