#!/usr/bin/env python3
"""Exercise qBittorrent credential and interface convergence and qui's copy of that login."""

import http.server
import json
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook

ROOT = Path(__file__).resolve().parents[1]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()

    def reply(self, status, payload=None, headers=None):
        content = b'' if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(content)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)


class Qbittorrent(Handler):
    """Both bridges: `/bypassed` accepts any login, like the Arr gateway."""

    def do_GET(self):
        state = self.server.state
        if self.path == '/bypassed/api/v2/app/networkInterfaceList':
            return self.reply(200, [{'name': name, 'value': name} for name in state['interfaces']])
        if self.path == '/bypassed/api/v2/app/preferences':
            return self.reply(200, state['preferences'])
        return self.reply(403)

    def do_POST(self):
        state = self.server.state
        bridge, _, path = self.path.removeprefix('/').partition('/')
        form = dict(urllib.parse.parse_qsl(self.body()))
        if path == 'api/v2/auth/login':
            if state['banned']:
                return self.reply(403)
            valid = (form['username'], form['password']) == state['login']
            return self.reply(204 if valid or bridge == 'bypassed' else 401)
        if path == 'api/v2/app/setPreferences' and bridge == 'bypassed':
            preferences = json.loads(form['json'])
            state['writes'] += 1
            state['banned'] = state['ban_after_write']
            if state['persist'] and 'web_ui_username' in preferences:
                state['login'] = (preferences.pop('web_ui_username'), preferences.pop('web_ui_password'))
            if state['persist']:
                state['preferences'].update(preferences)
            return self.reply(204)
        return self.reply(403)


class Qui(Handler):
    def handle_request(self):
        state = self.server.state
        body = json.loads(self.body() or '{}')
        path = self.path.removeprefix('/api/')
        if self.headers.get('Host') != 'qui.ts.diloreto.com':
            return self.reply(400)
        if path == 'auth/login':
            password = json.loads(state['account'].read_text())
            if password is None:
                return self.reply(428)
            if (body['username'], body['password']) != ('ansible', password):
                return self.reply(401)
            return self.reply(200, {}, {'Set-Cookie': 'qui_user_session=fixture; Path=/; HttpOnly; Secure'})
        if self.headers.get('Cookie') != 'qui_user_session=fixture':
            return self.reply(403)
        if self.command != 'GET' and not self.headers.get('X-Requested-With'):
            return self.reply(403)
        if path == 'auth/logout':
            state['logouts'] += 1
            return self.reply(200, {})
        suffix = path.removeprefix('instances').strip('/').split('/')
        instances = state['instances']
        if self.command == 'GET':
            return self.reply(200, [{'id': i, 'name': row['name']} for i, row in instances.items()])
        if suffix[1:] == ['test']:
            row = instances[int(suffix[0])]
            return self.reply(200, {'connected': (row['username'], row['password']) == state['login']})
        state['writes'].append((self.command, suffix[0]))
        if self.command == 'POST':
            new = max(instances, default=0) + 1
            instances[new] = body
            return self.reply(201, {'id': new})
        instances[int(suffix[0])].update(body)
        return self.reply(200, {'id': int(suffix[0])})

    do_GET = do_POST = do_PUT = handle_request


class Convergence(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix='qbittorrent-ansible-test-')
        self.addCleanup(workspace.cleanup)
        self.work = Path(workspace.name)
        self.age_key, self.recipient, self.sops = make_age_key(self.work)
        self.password = 'desired-password-' + 'p' * 32
        self.qui_password = 'qui-password-' + 'q' * 32

    def serve(self, handler, state):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        self.addCleanup(server.server_close)
        server.state = state
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return f'http://127.0.0.1:{server.server_port}'

    def converge(self, role, tasks_from, variables, *args, succeeds=True):
        play = self.work / 'test.yml'
        play.write_text(f'''---
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.include_role:
        name: sops_authority
        tasks_from: load
      vars:
        sops_authority_names: [production, download_clients]
    - ansible.builtin.include_role:
        name: {role}
        tasks_from: {tasks_from}
''')
        production = encrypt_sops(self.work, self.sops, self.recipient, 'production', {
            'QUI_ADMIN_PASSWORD': self.qui_password,
        }, 'yaml')
        clients = encrypt_sops(self.work, self.sops, self.recipient, 'download-clients', {
            'qbittorrent_username': 'admin', 'qbittorrent_password': self.password,
        }, 'yaml')
        inputs = self.work / 'vars.json'
        inputs.write_text(json.dumps({
            'sops_authority_production_file': str(production),
            'sops_authority_download_clients_file': str(clients),
            'sops_authority_age_keyfile': str(self.age_key),
            'sops_authority_sops_binary': self.sops,
            'mutation_admission_admitted': True,
            'ansible_become': False,
            **variables,
        }))
        result = run_local_playbook(ROOT, self.work, play, extra_args=['-e', f'@{inputs}', *args])
        output = result.stdout + result.stderr
        for secret in (self.qui_password, self.password):
            self.assertNotIn(secret, output)
        self.assertEqual(result.returncode == 0, succeeds, output)

    def qbittorrent(self, **overrides):
        state = {'login': ('admin', 'stale'), 'banned': False, 'persist': True, 'writes': 0,
                 'ban_after_write': False, 'interfaces': ['lo', 'eth0', 'tun0'],
                 'preferences': {'current_network_interface': '', 'current_interface_address': '',
                                 'listen_port': 44811}, **overrides}
        url = self.serve(Qbittorrent, state)
        return state, {
            'qbittorrent_maintenance_url': f'{url}/bypassed',
            'qbittorrent_login_url': f'{url}/authenticated',
        }

    def test_stale_password_is_replaced_once(self):
        state, urls = self.qbittorrent()
        self.converge('qbittorrent', 'credentials', urls, '--check')
        self.assertEqual(state['writes'], 0)
        self.converge('qbittorrent', 'credentials', urls)
        self.assertEqual(state['login'], ('admin', self.password))
        self.converge('qbittorrent', 'credentials', urls)
        self.assertEqual(state['writes'], 1)

    def test_ban_is_refused_and_unapplied_update_fails(self):
        state, urls = self.qbittorrent(banned=True)
        self.converge('qbittorrent', 'credentials', urls, succeeds=False)
        self.assertEqual(state['writes'], 0)
        for failure in ({'persist': False}, {'ban_after_write': True}):
            with self.subTest(failure=failure):
                _, urls = self.qbittorrent(**failure)
                self.converge('qbittorrent', 'credentials', urls, succeeds=False)

    def test_interface_is_bound_once_without_touching_other_preferences(self):
        state, urls = self.qbittorrent()
        self.converge('qbittorrent', 'interface', urls, '--check')
        self.assertEqual(state['writes'], 0)
        self.converge('qbittorrent', 'interface', urls)
        self.assertEqual(state['preferences'], {
            'current_network_interface': 'tun0', 'current_interface_name': 'tun0',
            'current_interface_address': '', 'listen_port': 44811})
        self.converge('qbittorrent', 'interface', urls)
        self.assertEqual(state['writes'], 1)

    def test_pinned_address_on_the_vpn_interface_is_cleared(self):
        state, urls = self.qbittorrent(preferences={
            'current_network_interface': 'tun0', 'current_interface_address': '10.2.0.2'})
        self.converge('qbittorrent', 'interface', urls)
        self.assertEqual(state['preferences']['current_interface_address'], '')

    def test_missing_vpn_interface_is_refused_and_unapplied_binding_fails(self):
        state, urls = self.qbittorrent(interfaces=['lo', 'eth0'])
        self.converge('qbittorrent', 'interface', urls, succeeds=False)
        self.assertEqual(state['writes'], 0)
        _, urls = self.qbittorrent(persist=False)
        self.converge('qbittorrent', 'interface', urls, succeeds=False)

    def qui(self, **overrides):
        """Serve qui plus a fake docker CLI for `inspect` and native account commands."""
        account = self.work / 'qui-account.json'
        account.write_text('null')
        calls = self.work / 'docker-calls'
        calls.write_text('')
        state = {'login': ('admin', self.password), 'account': account, 'writes': [], 'logouts': 0,
                 'instances': {4: {'name': 'Unrelated'}}, **overrides}
        docker = self.work / 'docker'
        docker.write_text(f'''#!{sys.executable}
import json, sys
from pathlib import Path
args = sys.argv[1:]
account = Path({str(account)!r})
if args[0] == "inspect":
    print("127.0.0.1")
    sys.exit()
assert args[:4] == ["exec", "--interactive", "qui", "qui"] and args[5:] == ["--username", "ansible"], args
exists = json.loads(account.read_text()) is not None
assert exists == (args[4] == "change-password"), args
with open({str(calls)!r}, "a") as log:
    log.write(args[4] + "\\n")
account.write_text(json.dumps(sys.stdin.read()))
''')
        docker.chmod(0o700)
        port = int(self.serve(Qui, state).rsplit(':', 1)[1])
        return state, calls, {'qui_docker_bin': str(docker), 'qui_port': port}

    def test_qui_account_and_instance_are_created_then_rotated_in_place(self):
        state, calls, variables = self.qui()
        self.converge('qui', 'main', variables, '--check')
        self.assertEqual((state['writes'], calls.read_text()), ([], ''))
        self.converge('qui', 'main', variables)
        self.converge('qui', 'main', variables)
        self.assertEqual(calls.read_text().split(), ['create-user'])
        self.password = 'rotated-password-' + 'r' * 32
        self.qui_password = 'rotated-qui-password-' + 's' * 32
        state['login'] = ('admin', self.password)
        self.converge('qui', 'main', variables)
        self.assertEqual(calls.read_text().split(), ['create-user', 'change-password'])
        self.assertEqual(json.loads(state['account'].read_text()), self.qui_password)
        self.assertEqual(state['writes'], [('POST', ''), ('PUT', '5'), ('PUT', '5')])
        self.assertEqual(state['instances'][5]['password'], self.password)
        self.assertEqual(state['instances'][4], {'name': 'Unrelated'})
        self.assertEqual(state['logouts'], 3)

    def test_qui_failed_qbittorrent_login_fails_and_ends_the_session(self):
        state, _, variables = self.qui(login=('admin', 'different'))
        self.converge('qui', 'main', variables, succeeds=False)
        self.assertEqual(state['logouts'], 1)


if __name__ == '__main__':
    unittest.main()
