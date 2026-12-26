#!/usr/bin/env python3
"""Native Turan login vault UI backed exclusively by the official bw CLI.

No custom cryptography, public vault service, detached process, or plaintext cache.
"""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

class SafeError(Exception):
    pass


def view(route):
    return {'type': 'view', 'view_id': route}


def item(id, title, route, subtitle='', actions=None):
    result = {'id': id, 'title': title, 'subtitle': subtitle, 'action': ({'type':'lock_session','view_id':route} if route == 'lock' else view(route))}
    if actions:
        result['actions'] = actions
    return result


def field(id, label, kind='text', default=None, required=False):
    value = {'id': id, 'label': label, 'type': kind, 'required': required}
    if default is not None:
        value['default'] = default
    return value


def form(title, fields, action, label):
    return {'type': 'form', 'title': title, 'fields': fields, 'action_id': action, 'submit_label': label}


def safe_url(value):
    parsed = urlsplit(value)
    return parsed.scheme in ('http', 'https') and bool(parsed.hostname) and not parsed.username and not parsed.password


def server_url(value):
    value = value.strip().rstrip('/')
    if any(char.isspace() or ord(char) < 32 for char in value) or '\\' in value:
        raise SafeError('Server URL must not contain whitespace or backslashes.')
    parsed = urlsplit(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SafeError('Set a valid HTTPS server URL in plugin settings.')
    return value


def identifier(value):
    if not UUID.fullmatch(value):
        raise SafeError('Invalid vault item.')
    return value


def escape(value):
    # Vault text is content, never Markdown actions or remote image requests.
    return str(value or '').translate(str.maketrans({c: '\\' + c for c in '\\`*_{}[]<>()!#|'})).replace('\n', ' ')


def encrypted_scratch():
    scratch = os.environ.get('TURAN_PLUGIN_TEMP_DIR')
    if os.environ.get('TURAN_PLUGIN_ENCRYPTED_TEMP') != '1' or not scratch:
        raise SafeError('Encrypted storage is required. Update Turan before unlocking.')
    root = Path(scratch)
    meta = root.lstat()
    if root.is_symlink() or not root.is_dir() or meta.st_uid != os.getuid() or meta.st_mode & 0o077 or meta.st_dev == root.parent.stat().st_dev:
        raise SafeError('Encrypted storage validation failed.')
    return root


def trusted_cli(value):
    path = Path(value)
    if not path.is_absolute():
        raise SafeError('Configure an absolute path to the official bw CLI.')
    try:
        path = path.resolve(strict=True)
        meta = path.stat()
    except OSError:
        raise SafeError('Install the official bw CLI and configure its absolute path.') from None
    if not path.is_file() or not os.access(path, os.X_OK) or meta.st_uid not in (0, os.getuid()) or meta.st_mode & 0o022:
        raise SafeError('The bw executable has unsafe ownership or permissions.')
    return str(path)


def cli_command(preferences):
    executable = trusted_cli(preferences.get('bw_path', '/opt/homebrew/bin/bw'))
    with open(executable, 'rb') as source:
        first_line = source.read(256).split(b'\n', 1)[0].strip()
    if first_line.startswith(b'#!/usr/bin/env node') or first_line.startswith(b'#!/usr/bin/node'):
        node = trusted_cli(preferences.get('node_path', '/opt/homebrew/bin/node'))
        return [node, executable]
    if first_line.startswith(b'#!') and not first_line.startswith((b'#!/usr/bin/python3', b'#!/usr/bin/node')):
        raise SafeError('Select the official standalone bw executable or its direct Node entrypoint; shell wrappers are unsupported.')
    return [executable]


def ask_verification(kind):
    # Public metadata only. Host keeps this request alive and returns the code
    # on the same pipe; no master password, token or code appears in argv/logs.
    print(json.dumps({'turan_auth_challenge': kind}), flush=True)
    try:
        message = json.loads(sys.stdin.readline())
        if set(message) != {'code'} or not isinstance(message['code'], str):
            raise ValueError()
        code = message['code'].strip()
        if not code or len(code) > 512 or any(ord(c) < 32 for c in code):
            raise ValueError()
        return code
    except (ValueError, TypeError):
        raise SafeError('Sign-in verification was cancelled. Try again.') from None


def email_login(command, env, email, password, method, responder=ask_verification):
    import select
    import time as monotonic_time
    env = env.copy()
    env.pop('BW_NOINTERACTION', None)
    env.pop('BW_SESSION', None)
    env['TURAN_BW_PASSWORD'] = password
    args = [*command, 'login', '--passwordenv', 'TURAN_BW_PASSWORD', '--method', method, '--raw']
    # Email too goes through stdin; the master password uses the official CLI
    # environment option. The live CLI process survives verification challenges.
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    output, diagnostic = bytearray(), bytearray()
    handled = set()
    deadline = monotonic_time.monotonic() + 110
    streams = {process.stdout: output, process.stderr: diagnostic}
    for stream in streams:
        os.set_blocking(stream.fileno(), False)
    try:
        while streams:
            if monotonic_time.monotonic() >= deadline:
                raise SafeError('Sign-in timed out. Try again.')
            ready, _, _ = select.select(list(streams), [], [], 0.1)
            for stream in ready:
                chunk = os.read(stream.fileno(), 8192)
                if not chunk:
                    streams.pop(stream, None)
                    continue
                streams[stream].extend(chunk)
                if len(output) > 65536 or len(diagnostic) > 131072:
                    raise SafeError('The CLI returned an unexpected sign-in response.')
            # Read only fixed CLI prompt markers. Never forward its diagnostics.
            clean = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', bytes(diagnostic))
            if b'Email address:' in clean and 'email' not in handled:
                process.stdin.write((email + '\n').encode())
                process.stdin.flush()
                handled.add('email')
            prompts = [(b'Two-step login code:', 'two_factor'),
                       (b'New device verification required. Enter OTP sent to login email:', 'device_verification')]
            for marker, kind in prompts:
                if marker in clean and kind not in handled:
                    code = responder(kind)
                    process.stdin.write((code + '\n').encode())
                    process.stdin.flush()
                    handled.add(kind)
            if b'Two-step login method:' in clean:
                raise SafeError('Choose a supported verification method in the sign-in form.')
        status = process.wait(timeout=2)
        if status:
            lowered = bytes(diagnostic).lower() + bytes(output).lower()
            if any(marker in lowered for marker in (b'authentication request', b'client_secret', b'captcha', b'coming from a bot')):
                raise SafeError('Bitwarden requires an additional authentication challenge. Use the optional personal API-key method in plugin settings.')
            raise SafeError('Sign-in failed. Check your email, master password and verification method.')
        session = output.decode('utf-8').strip()
        if not session or len(session) > 4096 or any(c.isspace() for c in session):
            raise SafeError('The CLI did not return a valid session.')
        return session
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                stream.close()
        output[:] = b'\0' * len(output)
        diagnostic[:] = b'\0' * len(diagnostic)


def server_choices(preferences):
    choices = [{'label':'Bitwarden US','value':'https://vault.bitwarden.com'}, {'label':'Bitwarden EU','value':'https://vault.bitwarden.eu'}]
    custom = server_url(preferences.get('server_url', 'https://vault.bitwarden.com'))
    if custom not in [choice['value'] for choice in choices]:
        choices.append({'label':'Custom server (Settings)','value':custom})
    return choices


class Vault:
    def __init__(self, preferences, session=None, clock=time.time):
        self.p = preferences
        self.server = server_url(preferences.get('server_url', 'https://vault.bitwarden.com'))
        self.client = preferences.get('client_id', '').strip()
        self.mode = preferences.get('auth_mode', 'api' if self.client else 'password')
        if self.mode not in ('password', 'api'):
            raise SafeError('Choose a supported sign-in method in plugin settings.')
        self.email = ''
        self.group = 'all'
        self.minutes = int(preferences.get('timeout_minutes', 60))
        if not 1 <= self.minutes <= 43200:
            raise SafeError('Lock timeout must be between 1 minute and 30 days (43200 minutes).')
        self.account = self.account_identity(self.client if self.mode == 'api' else '')
        self.incoming = session
        self.outgoing = None
        self.clock = clock
        self.session = None
        self.expires = 0
        self.directory = None
        self.env = None

    def account_identity(self, account):
        identity = str(Path(__file__).resolve().parent) + '\0' + self.server + '\0' + self.mode + '\0' + account
        return hashlib.sha256(identity.encode()).hexdigest()

    @contextlib.contextmanager
    def transaction(self):
        # Only the host's mounted, encrypted scratch filesystem is permitted.
        # No fallback to /tmp, the package or persistent plugin-data directories.
        os.umask(0o077)
        root = encrypted_scratch()
        with tempfile.TemporaryDirectory(prefix='turan-bw-', dir=root) as directory:
            self.directory = Path(directory)
            # Do not inherit loader, proxy, Node, Python or Bitwarden overrides.
            self.env = {key: os.environ[key] for key in ('LANG', 'LC_ALL') if key in os.environ}
            tmp = self.directory / 'tmp'
            tmp.mkdir(mode=0o700)
            self.env.update({'HOME':directory,'TMPDIR':str(tmp),'XDG_CACHE_HOME':str(tmp)})
            self.env.update({'BITWARDENCLI_APPDATA_DIR': directory, 'BW_NOINTERACTION': 'true', 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'})
            if self.incoming:
                state = json.loads(self.incoming)
                if self.mode == 'password':
                    candidate = state.get('server_url', self.server)
                    if candidate in [choice['value'] for choice in server_choices(self.p)]:
                        self.server = candidate
                    self.email = state.get('login_email', '')
                    self.group = state.get('group', 'all')
                    self.account = self.account_identity(self.email)
                deadline = min(state['expires'], state['created'] + self.minutes * 60)
                if state.get('account') == self.account and self.clock() < deadline and self.clock() >= state['created']:
                    self.session, self.expires, self.created = state['session'], deadline, state['created']
                    (self.directory / 'data.json').write_text(json.dumps(state['data']))
            completed = False
            try:
                if self.session:
                    self.bw('sync')
                    self.require_personal_account()
                yield self
                completed = True
            finally:
                self.outgoing = None
                if completed and self.session:
                    data = self.directory / 'data.json'
                    ttl = int(self.expires - self.clock())
                    if data.exists() and ttl > 0:
                        state = json.dumps({'server_url': self.server, 'login_email': self.email, 'group': self.group, 'account': self.account, 'session': self.session, 'created': self.created, 'expires': self.expires, 'data': json.loads(data.read_text())})
                        if len(state.encode()) > 8 * 1024 * 1024:
                            raise SafeError('Secure session is too large. Vault locked.')
                        self.outgoing = {'data': state, 'ttl_seconds': ttl, 'expires_at': int(self.expires)}
                self.session = None
                self.incoming = None

    def bw(self, *args, input=None, password=None, json_result=False):
        command = cli_command(self.p)
        env = self.env.copy()
        if self.session:
            if self.clock() >= self.expires:
                self.lock()
                raise SafeError('Session expired. Go back and unlock your vault.')
            env['BW_SESSION'] = self.session
        if password is not None:
            env['TURAN_BW_PASSWORD'] = password
        if args[:2] == ('login', '--apikey'):
            env['BW_CLIENTID'] = self.client
            env['BW_CLIENTSECRET'] = self.p['client_secret']
        try:
            result = subprocess.run([*command, *args, '--nointeraction'], input=input, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=90, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise SafeError('Bitwarden did not respond. Check the CLI installation and connection.') from None
        if self.session and self.clock() >= self.expires:
            self.lock()
            raise SafeError('Session expired. Unlock the vault again.')
        if result.returncode:
            # Never echo CLI diagnostics: they may include passwords, tokens or URLs.
            raise SafeError('Bitwarden request failed. Check credentials, connectivity and item permissions.')
        if json_result:
            try:
                return json.loads(result.stdout)
            except ValueError:
                raise SafeError('Bitwarden returned an unexpected response.') from None
        return result.stdout.strip()

    def lock(self):
        # Delete credentials before any further work; no network call required.
        self.session = None
        self.incoming = None
        self.outgoing = None

    def unlock(self, password, email='', method='0', server=None):
        if not isinstance(password, str) or not password or len(password) > 16384 or '\0' in password:
            raise SafeError('Enter your master password.')
        if self.mode == 'api' and (not self.client or not self.p.get('client_secret')):
            raise SafeError('Configure personal API credentials, or choose Email and master password in plugin settings.')
        if self.mode == 'password':
            if server is not None:
                if server not in [choice['value'] for choice in server_choices(self.p)]:
                    raise SafeError('Choose a configured Bitwarden server.')
                self.server = server
            email = email.strip()
            if '@' not in email or len(email) > 254 or any(ord(c) < 33 for c in email):
                raise SafeError('Enter a valid Bitwarden email address.')
            if method not in ('0', '1', '3'):
                raise SafeError('Choose a supported two-step verification method.')
            self.email = email
            self.account = self.account_identity(email)
        self.lock()
        (self.directory / 'data.json').unlink(missing_ok=True)
        self.bw('config', 'server', self.server)
        if self.mode == 'api':
            self.bw('login', '--apikey')
            session = self.bw('unlock', '--passwordenv', 'TURAN_BW_PASSWORD', '--raw', password=password)
        else:
            session = email_login(cli_command(self.p), self.env, email, password, method)
        if not session or '\n' in session:
            raise SafeError('Unable to unlock this vault.')
        self.session = session
        self.created = self.clock()
        self.expires = self.created + self.minutes * 60
        self.bw('sync')
        self.require_personal_account()
        if self.mode == 'password':
            remembered_email(self.p, self.email)

    def require_personal_account(self):
        organizations = self.bw('list', 'organizations', json_result=True)
        if not isinstance(organizations, list) or organizations:
            self.lock()
            raise SafeError('Organization policies cannot be verified by this adapter. Use the official Bitwarden client for this account.')

    def get(self, id):
        value = self.bw('get', 'item', identifier(id), json_result=True)
        if value.get('organizationId') or value.get('type') != 1 or value.get('deletedDate'):
            raise SafeError('Only active password login items are supported.')
        if value.get('reprompt'):
            raise SafeError('This login requires master-password re-prompt. Open it in the official Bitwarden client.')
        return value

    def save(self, values, id=None, current=None):
        name = values.get('name', '').strip()
        if not name or len(name) > 500:
            raise SafeError('Enter a name of at most 500 characters.')
        uri = values.get('uri', '').strip()
        if uri and not safe_url(uri):
            raise SafeError('Website must be an HTTP or HTTPS URL without embedded credentials.')
        old = current if current is not None else (self.get(id) if id else None)
        data = old or self.bw('get', 'template', 'item', json_result=True)
        if old and old.get('organizationId'):
            raise SafeError('Editing organization logins is deferred to the official Bitwarden client.')
        data.update({'type': 1, 'name': name, 'favorite': bool(values.get('favorite', False))})
        login = data.get('login') or {}
        login['username'] = values.get('username', '')
        password = values.get('password', '')
        if not old and not password:
            raise SafeError('Enter a password.')
        if password:
            login['password'] = password
        # Preserve all other URIs, matching rules, custom fields, notes and TOTP.
        uris = login.get('uris') or []
        if uris:
            uris[0]['uri'] = uri
        elif uri:
            uris = [{'uri': uri, 'match': None}]
        login['uris'] = uris
        data['login'] = login
        encoded = base64.b64encode(json.dumps(data).encode()).decode()
        # Encoded login data goes through stdin, never argv (base64 is not secrecy).
        if old:
            self.bw('edit', 'item', identifier(id), input=encoded, json_result=True)
        else:
            self.bw('create', 'item', input=encoded, json_result=True)


def remembered_email(preferences, email=None):
    # This file contains only an email address, never authentication material.
    root = Path(os.environ.get('TURAN_PLUGIN_DATA_DIR') or
                Path.home() / 'Library/Application Support/Turan/plugin-data/bitwarden-plugin')
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = root.lstat()
        if root.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return ''
        path = root / 'remembered-email.json'
        if preferences.get('remember_email', True) is False:
            path.unlink(missing_ok=True)
            return ''
        if email is not None:
            if path.is_symlink():
                return ''
            fd, temporary = tempfile.mkstemp(prefix='.email-', dir=root)
            try:
                with os.fdopen(fd, 'w') as stream:
                    json.dump({'email': email}, stream)
                os.replace(temporary, path)
            finally:
                Path(temporary).unlink(missing_ok=True)
            return email
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 2048:
                return ''
            value = json.load(stream).get('email', '')
            return value if isinstance(value, str) and len(value) <= 254 else ''
    except (OSError, ValueError, TypeError, AttributeError):
        return ''


def unlock_form(minutes, preferences=None, email='', message=None):
    preferences = preferences or {}
    saved = remembered_email(preferences)
    email = email or saved
    api = preferences.get('auth_mode', 'api' if preferences.get('client_id') else 'password') == 'api'
    fields = [] if api else [dict(field('server','Server','select', preferences.get('server_url','https://vault.bitwarden.com')), choices=server_choices(preferences)), field('email', 'Bitwarden email', default=email, required=True)]
    fields.append(field('password', f'Master password · locks after {minutes} minutes', 'password', required=True))
    if not api:
        fields.append(dict(field('method', 'Two-step method (if enabled)', 'select', '0'), choices=[
            {'label':'Authenticator app','value':'0'}, {'label':'Email','value':'1'}, {'label':'YubiKey OTP','value':'3'}]))
    screen = form('Unlock Bitwarden' if api else 'Sign in to Bitwarden', fields, 'unlock', 'Unlock Vault' if api else 'Sign In')
    screen['reset_navigation'] = True
    if message:
        screen['message'] = message
    return screen


def revision(data):
    if not isinstance(data.get('revisionDate'), str) or not data['revisionDate']:
        raise SafeError('The server did not provide a revision. Reopen this login in the official client.')
    return hashlib.sha256(str(data.get('revisionDate', '')).encode()).hexdigest()[:16]


def edit_form(vault, id=None):
    data = vault.get(id) if id else {}
    login = data.get('login') or {}
    uri = next((entry.get('uri') or '' for entry in login.get('uris') or []), '')
    return form('Edit Login' if id else 'New Login', [
        field('name', 'Name', default=data.get('name', ''), required=True),
        field('username', 'Username', default=login.get('username') or ''),
        field('password', 'New password (blank keeps current)' if id else 'Password', 'password', required=not id),
        field('uri', 'Website', default=uri),
        field('favorite', 'Favorite', 'boolean', data.get('favorite', False)),
    ], 'save:' + (id + ':' + revision(data) if id else 'new'), 'Save Login' if id else 'Create Login')


def list_screen(vault, query='', group=None):
    group = group if group is not None else vault.group
    entries = vault.bw('list', 'items', json_result=True)
    folders = {f['id']: f['name'] for f in vault.bw('list', 'folders', json_result=True)}
    matches = []
    for entry in entries:
        if entry.get('organizationId') or entry.get('type') != 1 or entry.get('deletedDate'):
            continue
        login = entry.get('login') or {}
        if group == 'favorites' and not entry.get('favorite'):
            continue
        if group not in ('all', 'favorites') and entry.get('folderId') != group:
            continue
        text = ' '.join([entry.get('name') or '', login.get('username') or '', *[u.get('uri') or '' for u in login.get('uris') or []]])
        if query.casefold() not in text.casefold():
            continue
        matches.append(entry)
    matches.sort(key=lambda e: (not e.get('favorite', False), (e.get('name') or '').casefold()))
    rows = [item('new', 'New Login', 'new', 'Create a password login'), item('lock', 'Lock Vault', 'lock', 'Clear the current vault session'), item('sync', 'Sync Vault', 'sync', 'Refresh from Bitwarden')]
    for row in rows:
        row['kind'] = 'action'
    for entry in matches[:47]:
        id = identifier(entry['id'])
        login = entry.get('login') or {}
        actions = [
            {'id':'copy-password','title':'Copy Password','action':{'type':'secure_copy','action_id':'password:' + id}},
            {'id':'copy-username','title':'Copy Username','action':{'type':'secure_copy','action_id':'username:' + id}},
            item('details', 'View Login', 'item:' + id),
            item('edit', 'Edit Login', 'edit:' + id),
            item('delete', 'Move to Trash…', 'delete:' + id),
        ]
        rows.append(item(id, entry.get('name') or 'Untitled Login', 'item:' + id,
            ' · '.join(filter(None, ['Favorite' if entry.get('favorite') else '', login.get('username'), folders.get(entry.get('folderId'))])), actions))
        rows[-1]['kind'] = 'password'
    choices = [{'label':'All Logins','value':'all'}, {'label':'Favorites','value':'favorites'}]
    choices.extend({'label': name[:200] or 'Folder', 'value': id} for id, name in list(folders.items())[:30])
    if group not in [choice['value'] for choice in choices]:
        group = 'all'
    vault.group = group
    return {'type':'search','reset_navigation':True,'title':'Bitwarden Vault','placeholder':'Search vault…','query':query,'action_id':'search','submit_label':'Search', 'fields':[dict(field('folder','Folder','select',group),choices=choices)], 'items':rows,
            'markdown': f'{len(matches)} logins' + (' · Showing 47. Refine your search.' if len(matches) > 47 else '')}


def detail(vault, id):
    data = vault.get(id)
    login = data.get('login') or {}
    uris = [u.get('uri') for u in login.get('uris') or [] if u.get('uri')]
    actions = [
        {'id':'password','title':'Copy Password','action':{'type':'secure_copy','action_id':'password:' + id}},
        {'id':'username','title':'Copy Username','action':{'type':'secure_copy','action_id':'username:' + id}},
        {'id':'reveal','title':'Reveal Password for 15 Seconds','action':{'type':'reveal_secret','action_id':'password:' + id}},
        item('edit','Edit Login','edit:' + id), item('delete','Move to Trash…','delete:' + id),
        item('vault','Back to Vault','vault'), item('lock','Lock Vault','lock'),
    ]
    if uris and safe_url(uris[0]):
        actions.insert(2, {'id':'open','title':'Open Website','action':{'type':'open_url','url':uris[0]}})
    return {'type':'detail','title':(data.get('name') or 'Login')[:200],
            'markdown': '', 'fields': [
                {'label':'Username','value':login.get('username') or '—'},
                {'label':'Password','value':'••••••••'},
                {'label':'Website','value':'\n'.join(uris) or '—'},
            ], 'actions': actions}


def dispatch(request, vault):
    kind = request.get('type')
    route = request.get('view_id', 'vault')
    values = request.get('values') or {}
    action = request.get('action_id', '')
    if kind == 'query':
        return {'items':[item('vault','Open Bitwarden Vault','vault')]}
    if kind == 'submit' and action == 'unlock':
        vault.unlock(values.get('password'), values.get('email', ''), values.get('method', '0'), values.get('server'))
        return list_screen(vault)
    if not vault.session:
        if kind == 'secure_copy':
            raise SafeError('Vault is locked.')
        return unlock_form(vault.minutes, dict(vault.p, server_url=vault.server), vault.email)
    if kind == 'secure_copy':
        column, _, id = action.partition(':')
        if column not in ('password', 'username'):
            raise SafeError('Unsupported clipboard action.')
        data = vault.get(id)
        return {'text': (data.get('login') or {}).get(column) or ''}
    if kind == 'submit':
        verb, _, id = action.partition(':')
        if verb == 'save':
            if id == 'new':
                vault.save(values)
            else:
                item_id, _, expected_revision = id.partition(':')
                current = vault.get(identifier(item_id))
                if revision(current) != expected_revision:
                    raise SafeError('This login changed. Reopen it before editing.')
                vault.save(values, item_id, current=current)
            return list_screen(vault)
        if verb == 'delete':
            if values.get('confirm') is not True:
                raise SafeError('Confirm moving this login to Trash.')
            data = vault.get(id)
            if data.get('organizationId'):
                raise SafeError('Use the official client to delete organization logins.')
            vault.bw('delete', 'item', identifier(id))
            return list_screen(vault)
        if action == 'search':
            return list_screen(vault, values.get('text', ''), values.get('folder', 'all'))
        raise SafeError('Unknown form action.')
    if route == 'lock':
        vault.lock()
        return unlock_form(vault.minutes, dict(vault.p, server_url=vault.server), vault.email)
    if route == 'sync':
        vault.bw('sync')
        return list_screen(vault)
    if route == 'vault':
        return list_screen(vault)
    if route == 'new':
        return edit_form(vault)
    verb, _, id = route.partition(':')
    identifier(id)
    if verb == 'item':
        return detail(vault, id)
    if verb == 'edit':
        return edit_form(vault, id)
    if verb == 'delete':
        data = vault.get(id)
        return form('Move Login to Trash', [field('confirm', 'Move “' + (data.get('name') or 'Login')[:100] + '” to Trash?', 'boolean', False)], 'delete:' + id, 'Move to Trash')
    raise SafeError('Unknown vault page.')


def main():
    os.umask(0o077)
    request = json.loads(sys.stdin.readline())
    response, session = None, None
    try:
        vault = Vault(request.get('preferences') or {}, request.get('session'))
        if request.get('type') == 'query':
            response = {'items': [item('vault', 'Open Bitwarden Vault', 'vault')]}
        elif not request.get('session') and not (request.get('type') == 'submit' and request.get('action_id') == 'unlock'):
            if request.get('type') == 'secure_copy':
                raise SafeError('Vault locked.')
            response = unlock_form(vault.minutes, dict(vault.p, server_url=vault.server), vault.email)
        else:
            with vault.transaction():
                response = dispatch(request, vault)
                if vault.session and response.get('type') in ('search', 'detail', 'form'):
                    response['expires_at'] = int(vault.expires)
                    response['expiry_view_id'] = 'vault'
            session = vault.outgoing
            # Keychain/system helpers can block: recheck before releasing a secret.
            if session and vault.clock() >= vault.expires:
                raise SafeError('Vault session expired.')
    except SafeError as error:
        if request.get('type') == 'submit' and request.get('action_id') == 'unlock':
            email = (request.get('values') or {}).get('email', '')
            preferences = dict(request.get('preferences') or {})
            selected = (request.get('values') or {}).get('server')
            if selected in [choice['value'] for choice in server_choices(preferences)]:
                preferences['server_url'] = selected
            response = unlock_form(int(preferences.get('timeout_minutes', 60)), preferences, email, str(error))
        else:
            response = {'type':'detail','title':'Bitwarden','reset_navigation': True,'markdown':str(error),'actions':[item('retry','Open Vault','vault')]}
        session = None
        if request.get('type') == 'secure_copy':
            sys.exit(1)
    except Exception:
        # Fail closed; no exception text, traceback, CLI output or request body.
        sys.exit(1)
    print(json.dumps({'response': response, 'session': session}))

if __name__ == '__main__':
    main()
