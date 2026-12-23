#!/usr/bin/env python3
"""Exercise qBittorrent credential convergence and qui's copy of that login."""

import http.server
import json
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook

ROOT = Path(__file__).resolve().parents[1]
QUI_KEY = 'ab' * 32


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()

    def reply(self, status, payload=None):
        content = b'' if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)


class Qbittorrent(Handler):
    """Both bridges: `/bypassed` accepts any login, like the Arr gateway."""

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
            if state['persist']:
                state['login'] = (preferences['web_ui_username'], preferences['web_ui_password'])
            return self.reply(204)
        return self.reply(403)


class Qui(Handler):
    def handle_request(self):
        state = self.server.state
        if self.headers.get('X-API-Key') != QUI_KEY:
            return self.reply(401)
        body = json.loads(self.body() or '{}')
        suffix = self.path.removeprefix('/api/instances').strip('/').split('/')
        instances = state['instances']
        if self.command == 'GET' and suffix == ['']:
            return self.reply(200, [{'id': i, 'name': row['name']} for i, row in instances.items()])
        if state['read_only']:
            return self.reply(403)
        if suffix[1:] == ['test']:
            row = instances[int(suffix[0])]
            return self.reply(200, {'connected': (row['username'], row['password']) == state['login']})
        if not body.get('name') or not body.get('host'):
            return self.reply(400)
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
            'QUI_CONVERGENCE_API_KEY': QUI_KEY,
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
            **variables,
        }))
        result = run_local_playbook(ROOT, self.work, play, extra_args=['-e', f'@{inputs}', *args])
        output = result.stdout + result.stderr
        for secret in (QUI_KEY, self.password):
            self.assertNotIn(secret, output)
        self.assertEqual(result.returncode == 0, succeeds, output)

    def qbittorrent(self, **overrides):
        state = {'login': ('admin', 'stale'), 'banned': False, 'persist': True, 'writes': 0, **overrides}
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
        _, urls = self.qbittorrent(persist=False)
        self.converge('qbittorrent', 'credentials', urls, succeeds=False)

    def test_qui_instance_is_created_then_rotated_in_place(self):
        state = {'login': ('admin', self.password), 'read_only': False, 'writes': [],
                 'instances': {4: {'name': 'Unrelated'}}}
        url = {'qui_api_url': self.serve(Qui, state) + '/api'}
        self.converge('qui', 'main', url, '--check')
        self.assertEqual(state['writes'], [])
        self.converge('qui', 'main', url)
        self.password = 'rotated-password-' + 'r' * 32
        state['login'] = ('admin', self.password)
        self.converge('qui', 'main', url)
        self.assertEqual(state['writes'], [('POST', ''), ('PUT', '5')])
        self.assertEqual(state['instances'][5]['password'], self.password)
        self.assertEqual(state['instances'][4], {'name': 'Unrelated'})

    def test_qui_refuses_a_read_only_key_and_a_failed_login(self):
        state = {'login': ('admin', 'different'), 'read_only': True, 'writes': [], 'instances': {}}
        url = {'qui_api_url': self.serve(Qui, state) + '/api'}
        self.converge('qui', 'preflight', url, succeeds=False)
        state['read_only'] = False
        self.converge('qui', 'main', url, succeeds=False)


if __name__ == '__main__':
    unittest.main()
