import base64
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plugin

ID = '12345678-1234-1234-1234-123456789012'
ENTRY = {'id':ID,'type':1,'name':'Github','revisionDate':'2026-01-01','login':{'username':'ada','password':'do-not-leak','totp':'keep-totp','uris':[{'uri':'https://github.com','match':1},{'uri':'https://example.com','match':0}]}, 'notes':'keep-notes','fields':[{'name':'hidden','value':'keep-field','type':1}], 'favorite':True}
PREFS = {'client_id':'user.example','client_secret':'test-api-key','timeout_minutes':5}

class VaultTests(unittest.TestCase):
    def vault(self, now=1000):
        return plugin.Vault(PREFS, clock=lambda: now)

    def test_server_rejects_insecure_and_credential_urls(self):
        for url in ['http://localhost', 'https://user:password@example.com', 'file:///tmp/vault','https://example.com?token=secret', 'https://example.com/#fragment', 'https://vault.example/\npath', 'https://vault.example/\\path']:
            with self.assertRaises(plugin.SafeError):
                plugin.server_url(url)
        self.assertEqual(plugin.server_url('https://vault.example.com/'), 'https://vault.example.com')

    def test_listing_never_returns_passwords_notes_totp_or_hidden_fields(self):
        vault = self.vault()
        vault.bw = lambda *args, **kw: [copy.deepcopy(ENTRY),dict(ENTRY,id='card',type=3),dict(ENTRY,id='note',type=2)] if args[:2] == ('list','items') else []
        screen = plugin.list_screen(vault)
        raw = json.dumps(screen)
        for secret in ['do-not-leak','keep-totp','keep-notes','keep-field']:
            self.assertNotIn(secret, raw)
        self.assertEqual(len(screen['items']),4)
        self.assertEqual(screen['items'][-1]['actions'][0]['action']['type'], 'secure_copy')

    def test_edit_preserves_unmanaged_fields_and_uses_stdin(self):
        vault = self.vault()
        vault.get = lambda id: copy.deepcopy(ENTRY)
        recorded = []
        vault.bw = lambda *args, **kw: recorded.append((args,kw)) or {}
        vault.save({'name':'Edited','username':'new','password':'','uri':'https://new.example','favorite':False},ID)
        args, kwargs = recorded[0]
        self.assertEqual(args,('edit','item',ID))
        data = json.loads(base64.b64decode(kwargs['input']))
        self.assertEqual(data['login']['password'],'do-not-leak')
        self.assertEqual(data['login']['totp'],'keep-totp')
        self.assertEqual(data['login']['uris'][1], ENTRY['login']['uris'][1])
        self.assertEqual(data['login']['uris'][0]['match'],1)
        self.assertEqual(data['notes'],'keep-notes')
        self.assertEqual(data['fields'],ENTRY['fields'])

    def test_required_master_password_reprompt_is_not_bypassed(self):
        vault = self.vault()
        vault.bw = lambda *args, **kw: dict(ENTRY, reprompt=1)
        with self.assertRaises(plugin.SafeError):
            vault.get(ID)

    def test_locked_vault_never_serves_secure_copy(self):
        vault = self.vault()
        vault.get = lambda id: self.fail('Should not read a locked vault')
        with self.assertRaises(plugin.SafeError):
            plugin.dispatch({'type':'secure_copy','action_id':'password:'+ID},vault)

    def test_delete_requires_explicit_confirmation(self):
        vault = self.vault()
        vault.session = 'fake-session'
        vault.bw = lambda *args, **kw: self.fail('Must not delete')
        with self.assertRaises(plugin.SafeError):
            plugin.dispatch({'type':'submit','action_id':'delete:'+ID,'values':{'confirm':False}},vault)

    def state(self, vault, **overrides):
        value = {'account':vault.account,'session':'fake-session','created':1000,'expires':1300,'data':{'encrypted':'vault','accessToken':'synthetic-token'}}
        value.update(overrides)
        return json.dumps(value)

    def test_expiry_clock_rollback_and_account_binding_drop_incoming_sessions(self):
        for now, minutes, account in [(1300,5,None),(1100,1,None),(900,5,None),(1001,5,'different-server')]:
            vault = self.vault(now)
            vault.minutes = minutes
            vault.incoming = self.state(vault, **({'account':account} if account else {}))
            with tempfile.TemporaryDirectory() as root, patch('plugin.encrypted_scratch', return_value=Path(root)):
                with vault.transaction():
                    self.assertIsNone(vault.session)
                self.assertIsNone(vault.outgoing)
                self.assertEqual(list(Path(root).iterdir()), [])

    def test_state_uses_only_encrypted_workspace_and_returns_volatile_envelope(self):
        vault = self.vault(1001)
        vault.incoming = self.state(vault)
        vault.bw = lambda *args, **kwargs: [] if args[:2] == ('list','organizations') else ''
        with tempfile.TemporaryDirectory() as root, patch('plugin.encrypted_scratch',return_value=Path(root)), patch.dict(os.environ,{'BW_SESSION':'foreign','NODE_TLS_REJECT_UNAUTHORIZED':'0','HTTP_PROXY':'http://proxy.invalid','PYTHONPATH':'/untrusted','TURAN_BW_PASSWORD':'foreign'}):
            with vault.transaction():
                directory = vault.directory
                self.assertEqual(directory.stat().st_mode & 0o777,0o700)
                self.assertEqual((directory/'data.json').stat().st_mode & 0o777,0o600)
                for name in ['BW_SESSION','NODE_TLS_REJECT_UNAUTHORIZED','HTTP_PROXY','PYTHONPATH','TURAN_BW_PASSWORD']:
                    self.assertNotIn(name,vault.env)
                self.assertEqual(vault.session,'fake-session')
            self.assertFalse(directory.exists())
            self.assertEqual(json.loads(vault.outgoing['data'])['session'],'fake-session')
            self.assertEqual(vault.outgoing['ttl_seconds'],299)
            self.assertEqual(vault.outgoing['expires_at'],1300)

    def test_missing_or_unmounted_encryption_never_falls_back_to_plaintext(self):
        for marker in ['0','1']:
            with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,{'TURAN_PLUGIN_TEMP_DIR':root,'TURAN_PLUGIN_ENCRYPTED_TEMP':marker}):
                with self.assertRaises(plugin.SafeError):
                    with self.vault().transaction():
                        self.fail('Must not execute outside encrypted mount')
                self.assertEqual(list(Path(root).iterdir()),[])

    def test_transaction_error_destroys_the_session_instead_of_restoring_it(self):
        vault = self.vault(1001)
        vault.incoming = self.state(vault)
        vault.bw = lambda *args, **kwargs: [] if args[:2] == ('list','organizations') else ''
        with tempfile.TemporaryDirectory() as root, patch('plugin.encrypted_scratch',return_value=Path(root)):
            with self.assertRaises(plugin.SafeError):
                with vault.transaction():
                    raise plugin.SafeError('synthetic failure')
            self.assertIsNone(vault.session)
            self.assertIsNone(vault.outgoing)
            self.assertEqual(list(Path(root).iterdir()),[])

    def test_organization_memberships_are_refused_when_policy_cannot_be_verified(self):
        vault = self.vault()
        vault.session = 'fake-session'
        vault.bw = lambda *args, **kwargs: [{'id':'organization'}]
        with self.assertRaises(plugin.SafeError):
            vault.require_personal_account()
        self.assertIsNone(vault.session)

    def test_organization_items_are_refused_even_if_requested_directly(self):
        vault = self.vault()
        vault.bw = lambda *args, **kwargs: dict(ENTRY,organizationId='organization')
        with self.assertRaises(plugin.SafeError):
            vault.get(ID)

    def test_cli_path_is_absolute_explicit_and_not_group_or_world_writable(self):
        with self.assertRaises(plugin.SafeError):
            plugin.trusted_cli('bw')
        with tempfile.TemporaryDirectory() as root:
            executable = Path(root)/'bw'
            executable.write_text('#!/bin/sh\nexit 0\n')
            executable.chmod(0o777)
            with self.assertRaises(plugin.SafeError):
                plugin.trusted_cli(str(executable))
            executable.chmod(0o700)
            self.assertEqual(plugin.trusted_cli(str(executable)),str(executable.resolve()))

    def test_node_cli_does_not_resolve_its_interpreter_from_path(self):
        with tempfile.TemporaryDirectory() as root:
            bw, node = Path(root)/'bw', Path(root)/'node'
            bw.write_text('#!/usr/bin/env node\n')
            node.write_text('synthetic-node')
            bw.chmod(0o700)
            node.chmod(0o700)
            self.assertEqual(plugin.cli_command({'bw_path':str(bw),'node_path':str(node)}),[str(node.resolve()),str(bw.resolve())])
            bw.write_text('#!/bin/sh\n')
            with self.assertRaises(plugin.SafeError):
                plugin.cli_command({'bw_path':str(bw),'node_path':str(node)})

    def test_stale_edit_revision_does_not_mutate_any_item(self):
        vault = self.vault()
        vault.session = 'fake-session'
        vault.get = lambda id: copy.deepcopy(ENTRY)
        vault.save = lambda *args, **kwargs: self.fail('Stale edit must not write')
        with self.assertRaises(plugin.SafeError):
            plugin.dispatch({'type':'submit','action_id':'save:'+ID+':outdated','values':{'name':'Edited'}},vault)

    def test_lock_action_is_explicit_and_never_needs_a_network_request(self):
        vault = self.vault()
        vault.session = 'fake-session'
        vault.bw = lambda *args,**kwargs: self.fail('Lock must be local')
        response = plugin.dispatch({'type':'view','view_id':'lock'},vault)
        self.assertIsNone(vault.session)
        self.assertTrue(response['reset_navigation'])
        self.assertEqual(plugin.item('lock','Lock','lock')['action']['type'],'lock_session')

    def test_password_input_is_not_prefilled_when_editing(self):
        vault = self.vault()
        vault.get = lambda id: copy.deepcopy(ENTRY)
        screen = plugin.edit_form(vault,ID)
        self.assertNotIn('do-not-leak',json.dumps(screen))
        self.assertEqual(screen['fields'][2]['type'],'password')

    def test_copy_reads_current_item_and_detail_stays_masked(self):
        vault = self.vault()
        vault.session = 'fake-session'
        vault.get = lambda id: copy.deepcopy(ENTRY)
        screen = plugin.detail(vault,ID)
        self.assertNotIn('do-not-leak',json.dumps(screen))
        response = plugin.dispatch({'type':'secure_copy','action_id':'password:'+ID},vault)
        self.assertEqual(response,{'text':'do-not-leak'})

    def test_api_keys_and_password_are_not_in_cli_arguments(self):
        vault = self.vault()
        vault.env = {}
        observed = []
        def run(args, **kwargs):
            observed.append((args,kwargs))
            return type('Result',(),{'returncode':0,'stdout':'result','stderr':''})()
        with patch('plugin.cli_command',return_value=['/official/bw']), patch('plugin.subprocess.run',side_effect=run):
            vault.bw('login','--apikey')
            vault.bw('unlock','--passwordenv','TURAN_BW_PASSWORD','--raw',password='master-secret')
        for args, kwargs in observed:
            self.assertNotIn('test-api-key',args)
            self.assertNotIn('master-secret',args)
            self.assertFalse(kwargs.get('shell',False))
        self.assertEqual(observed[0][1]['env']['BW_CLIENTSECRET'],'test-api-key')
        self.assertEqual(observed[1][1]['env']['TURAN_BW_PASSWORD'],'master-secret')

    def test_password_mode_needs_no_api_identifiers_or_key(self):
        vault = plugin.Vault({'auth_mode':'password'},clock=lambda:1000)
        self.assertEqual(vault.mode,'password')
        screen = plugin.unlock_form(5, vault.p)
        self.assertEqual([f['id'] for f in screen['fields']],['server','email','password','method'])
        self.assertFalse(any(f['id'] in ('client_id','client_secret') for f in screen['fields']))

    def test_email_login_keeps_verification_on_stdin_and_masks_all_diagnostics(self):
        import sys
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'synthetic_login.py'
            path.write_text('''import os, sys
assert all(secret not in sys.argv for secret in ['user@example.test','SYNTHETIC_MASTER','123456','654321'])
assert os.environ['TURAN_BW_PASSWORD']=='SYNTHETIC_MASTER'
assert 'BW_NOINTERACTION' not in os.environ
sys.stderr.write('Email address:');sys.stderr.flush()
assert sys.stdin.readline().strip()=='user@example.test'
sys.stderr.write('Two-step login code:');sys.stderr.flush()
assert sys.stdin.readline().strip()=='123456'
sys.stderr.write('New device verification required. Enter OTP sent to login email:');sys.stderr.flush()
assert sys.stdin.readline().strip()=='654321'
print('SYNTHETIC_VALID_SESSION')
''')
            seen = []
            def respond(kind):
                seen.append(kind)
                return '123456' if kind=='two_factor' else '654321'
            session = plugin.email_login([sys.executable,str(path)],{'BW_NOINTERACTION':'true'},'user@example.test','SYNTHETIC_MASTER','0',respond)
            self.assertEqual(session,'SYNTHETIC_VALID_SESSION')
            self.assertEqual(seen,['two_factor','device_verification'])

    def test_cancelled_email_verification_kills_the_cli_child(self):
        import sys
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'synthetic_login.py'
            pidfile = Path(root)/'pid'
            path.write_text("import os,sys,time\nfrom pathlib import Path\nPath("+repr(str(pidfile))+").write_text(str(os.getpid()))\nsys.stderr.write('Two-step login code:');sys.stderr.flush()\nsys.stdin.readline()\ntime.sleep(60)\n")
            def cancelled(kind):
                raise plugin.SafeError('cancelled')
            with self.assertRaises(plugin.SafeError):
                plugin.email_login([sys.executable,str(path)],{},'user@example.test','SYNTHETIC_MASTER','0',cancelled)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pidfile.read_text()),0)

    def test_email_login_failure_never_exposes_cli_output(self):
        import sys
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'synthetic_login.py'
            path.write_text("import sys\nsys.stderr.write('SYNTHETIC_MASTER_AND_TOKEN')\nsys.exit(1)\n")
            with self.assertRaises(plugin.SafeError) as error:
                plugin.email_login([sys.executable,str(path)],{},'user@example.test','SYNTHETIC_MASTER','0')
            self.assertNotIn('SYNTHETIC_MASTER_AND_TOKEN',str(error.exception))

if __name__ == '__main__':
    unittest.main()

class RememberEmailTests(unittest.TestCase):
    def test_default_remembers_only_email_and_opt_out_deletes_it(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'TURAN_PLUGIN_DATA_DIR': root}):
            self.assertEqual(plugin.remembered_email({}, 'test@example.com'), 'test@example.com')
            self.assertEqual(plugin.remembered_email({}), 'test@example.com')
            data = json.loads((Path(root) / 'remembered-email.json').read_text())
            self.assertEqual(data, {'email':'test@example.com'})
            self.assertEqual((Path(root) / 'remembered-email.json').stat().st_mode & 0o777, 0o600)
            self.assertEqual(plugin.remembered_email({'remember_email':False}), '')
            self.assertFalse((Path(root) / 'remembered-email.json').exists())

    def test_symlink_cannot_read_or_overwrite_another_file(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'TURAN_PLUGIN_DATA_DIR': root}):
            target = Path(root) / 'target'
            target.write_text('sentinel')
            (Path(root) / 'remembered-email.json').symlink_to(target)
            self.assertEqual(plugin.remembered_email({}), '')
            self.assertEqual(plugin.remembered_email({}, 'test@example.com'), '')
            self.assertEqual(target.read_text(), 'sentinel')

class ListPresentationTests(unittest.TestCase):
    def test_actions_and_passwords_are_distinguished_and_filter_is_retained(self):
        vault = plugin.Vault(PREFS, clock=lambda:1000)
        vault.bw = lambda *args, **kwargs: [copy.deepcopy(ENTRY)] if args[:2] == ('list','items') else []
        screen = plugin.list_screen(vault, group='favorites')
        self.assertEqual([row['kind'] for row in screen['items']], ['action'] * 3 + ['password'])
        self.assertEqual(screen['fields'][0]['default'], 'favorites')
        again = plugin.list_screen(vault)
        self.assertEqual(again['fields'][0]['default'], 'favorites')
        self.assertNotIn('do-not-leak', json.dumps(again))

class DetailPresentationTests(unittest.TestCase):
    def test_detail_uses_separate_label_and_value_fields_without_password(self):
        vault = plugin.Vault(PREFS, clock=lambda:1000)
        vault.get = lambda id: copy.deepcopy(ENTRY)
        result = plugin.detail(vault, ID)
        self.assertEqual([field['label'] for field in result['fields']], ['Username','Password','Website'])
        self.assertEqual(result['fields'][1]['value'], '••••••••')
        self.assertEqual(result['markdown'], '')
        self.assertNotIn('do-not-leak', json.dumps(result))

class SessionDurationTests(unittest.TestCase):
    def test_duration_accepts_thirty_days_and_rejects_values_outside_bounds(self):
        for minutes in (1, 61, 1440, 43200):
            self.assertEqual(plugin.Vault(dict(PREFS, timeout_minutes=minutes)).minutes, minutes)
        for minutes in (0, 43201):
            with self.assertRaises(plugin.SafeError):
                plugin.Vault(dict(PREFS, timeout_minutes=minutes))

class DefaultSessionDurationTests(unittest.TestCase):
    def test_default_lock_timeout_is_one_hour(self):
        self.assertEqual(plugin.Vault({}).minutes, 60)
