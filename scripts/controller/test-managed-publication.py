#!/usr/bin/env python3
"""Exercise the installed Komodo launcher and host publication command path offline."""

from contextlib import contextmanager
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from unittest.mock import patch

from compose_credential_inputs import InputRefusal

ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / 'ansible/roles/komodo/files'
spec = importlib.util.spec_from_file_location('publication', FILES / 'managed-publication.py')
pub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub)
RESOURCES = tomllib.loads((ROOT / 'komodo/resources.toml').read_text())
STACK = RESOURCES['stack'][0]['config']
REVISION = 'a' * 40
NEXT = 'b' * 40
SECRET = b'synthetic-private-input'
PIN = '@sha256:' + 'f' * 64


class SocketFixture(socketserver.UnixStreamServer):
    allow_reuse_address = False

    def __init__(self, path, handle):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                status, data = handle(self.rfile)
                try:
                    self.wfile.write(f'HTTP/1.0 {status}\r\nContent-Length: {len(data)}\r\n\r\n'.encode() + data)
                except BrokenPipeError:
                    pass

        # A relative socket address avoids BSD's short Unix socket path limit.
        prior = os.getcwd()
        try:
            os.chdir(path.parent)
            super().__init__(path.name, Handler)
        finally:
            os.chdir(prior)


class PublicationPath(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='publication-path-'))).resolve()
        self.state, self.live = self.work / 'state', self.work / 'live'
        self.checkout = self.work / 'checkout'
        self.lock = self.work / 'host.lock'
        self.lock.touch(mode=0o600)
        for folder in (self.state, self.live, self.live / 'credentials', self.checkout):
            folder.mkdir(mode=0o700)
        self.revision = REVISION
        self.events = []
        self.refusals = []
        self.admitted = b'ADMITTED'
        self.fail_up = False
        self.dirty = False
        self.image_only = True
        self.references_retired = False
        self.retire = False
        self.advance_clock = {}
        self.clock_offset = 0
        self.env = {'HOME': str(self.work), 'PATH': os.environ['PATH'], 'TMPDIR': str(self.work)}
        self.launcher = self.work / 'docker-compose'
        self.launcher.write_text((FILES / 'docker-compose').read_text().replace('/run/home-lab-publication/compose.sock', '../compose.sock'))
        self.patch(pub, STATE=self.state, CHECKOUT=self.checkout, LIVE=self.live, LOCK=self.lock, BACKUP='./backup.sock', OWNER=os.getuid(),
                   ENV=self.env, private_object_store=lambda *_: None,
                   clean_checkout=self.select, archive_tree=self.archive, match=self.match,
                   protected=self.protected, compose=self.compose, observe=self.observe, bind_matches=lambda *_: True,
                   containers=self.containers, tree_sync=self.sync, check_readback=self.readback)
        self.patch(pub.os, fchown=lambda fd, uid, gid: None)
        original_git = pub.git
        self.patch(pub, git=lambda repo, action, *args: b'' if action == 'merge-base' else original_git(repo, action, *args))
        self.start_socket(self.work / 'compose.sock', self.request)
        self.start_socket(self.checkout / 'backup.sock', self.backup)
        # Use the fixture checkout as curl's CWD for the relative Backup socket only.
        original_command = pub.command
        self.patch(pub, command=lambda argv, **kwargs: original_command(argv, **(
            {**kwargs, 'cwd': self.checkout} if argv[0].endswith('/curl') else kwargs)))
        for filename in pub.DB_FILES:
            self.write(pub.live_file(filename), b'synthetic-existing-database-password')
        self.write(self.live / 'production.env', b'FIXTURE=synthetic-old\n')
        self.write(pub.live_file('shared'), b'synthetic-old')
        self.write(pub.live_file('old'), b'synthetic-old-managed')
        self.write(pub.live_file('untracked'), b'synthetic-not-owned')

    def patch(self, subject, **values):
        self.enterContext(patch.multiple(subject, **values))

    def start_socket(self, path, handler):
        server = self.enterContext(SocketFixture(path, handler))
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

    def request(self, stream):
        try:
            return '200 OK', pub.serve(stream)
        except (pub.Refused, InputRefusal, OSError) as exc:
            self.refusals.append(str(exc))
            return '409 Conflict', str(exc).encode()

    def backup(self, stream):
        method, route, version = stream.readline().split()
        self.assertEqual((method, version), (b'GET', b'HTTP/1.0'))
        while stream.readline() != b'\r\n':
            pass
        self.check_locked()
        self.events.append(('backup', route))
        return '200 OK', self.admitted

    def check_locked(self):
        with self.lock.open('rb') as competitor, self.assertRaises(BlockingIOError):
            fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def write(path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def protected(self, path, mode, *, directory=False, group=0):
        self.assertTrue(path.is_dir() if directory else path.is_file())
        self.assertFalse(path.is_symlink())
        self.assertEqual(path.stat().st_mode & 0o777, mode)

    def select(self, checkout, objects, expected):
        self.assertEqual(checkout, self.checkout)
        if self.dirty or (expected and expected != self.revision):
            raise InputRefusal('checkout_not_clean_main')
        self.events.append(('selected', self.revision))
        return self.revision

    def match(self, checkout, baseline, revision, *, allow_image_only):
        self.assertTrue(allow_image_only)
        if not self.image_only or baseline != REVISION:
            raise InputRefusal('reviewed_inputs_changed')

    def manifest(self):
        keys = {**pub.DB_FILES, 'shared': 'SYNTHETIC_SHARED'}
        if not self.retire:
            keys['old'] = 'SYNTHETIC_OLD'
        return json.dumps({'files': [{'path': str(pub.live_file(name)), 'key': key, 'owner': '0',
                                     'group': '0', 'mode': '0600'} for name, key in keys.items()]}).encode()

    def archive(self, checkout, revision, dest):
        (dest / 'services').mkdir()
        (dest / 'services' / 'credentials.json').write_bytes(self.manifest())
        (dest / 'docker-compose.yml').write_text('include: [./services/readers.yml]\n')
        (dest / 'services' / 'readers.yml').write_text('services: {reader: {image: example/reader:1}}\n')

    def stage(self, *, revision=None, value=SECRET, env_value=None, db_value=None, record=True):
        folder = self.state / ('stage.' + str(len(list(self.state.iterdir()))))
        (folder / 'credentials').mkdir(mode=0o700, parents=True)
        folder.chmod(0o700)
        self.write(folder / 'manifest.json', self.manifest())
        self.write(folder / 'production.env', b'FIXTURE=' + (env_value or value) + b'\n')
        for item in json.loads(self.manifest())['files']:
            name = Path(item['path']).name
            content = (db_value or pub.live_file(name).read_bytes()) if name in pub.DB_FILES else value
            self.write(folder / 'credentials' / name, content)
        if record:
            pub.record_render(revision or self.revision, folder.name)
        return folder

    def compose(self, source, env, *args, overlay=None, **kwargs):
        self.check_locked()
        self.events.append((args[0], self.revision))
        self.clock_offset += self.advance_clock.get(args[0], 0)
        if args[0] == 'pull':
            return b''
        if args[0] == 'restart':
            self.assertFalse((self.state / 'journal').exists())
            self.assertEqual(env, self.live / 'production.env')
            return b''
        if args[0] == 'up':
            self.assertTrue((self.state / 'journal' / 'transaction.json').exists())
            self.assertEqual(env, self.live / 'production.env')
            if self.fail_up:
                raise pub.Refused('compose_up_failed')
            return b''
        self.assertIn(args, (('config', '--format', 'json', '--no-env-resolution'),
                             ('config', '--format', 'json', '--no-env-resolution', '--no-interpolate')))
        keys = [Path(item['path']).name for item in json.loads(self.manifest())['files']]
        services = {reader: {'image': 'example/reader:1' + PIN, 'environment': {'PRIVATE': SECRET.decode()},
                             'secrets': [{'source': 'shared'}]} for reader in ('nextcloud', 'nextcloud-cron')}
        services['db'] = {'image': 'example/database:1' + PIN, 'secrets': [{'source': name} for name in pub.DB_FILES]}
        services['peer'] = {'image': ('example/peer:2' if self.revision == NEXT else 'example/peer:1') + PIN}
        if 'old' in keys:
            services['nextcloud']['secrets'].append({'source': 'old'})
        if overlay:
            for name, definition in pub.read(overlay)['services'].items():
                services[name].update(definition)
        return json.dumps({'services': services, 'secrets': {name: {'file': str(pub.live_file(name))} for name in keys}}).encode()

    def observe(self, source):
        data = [{'Source': str(pub.live_file(name)), 'Destination': '/run/secrets/' + name, 'Type': 'bind'} for name in pub.DB_FILES]
        return [('db-instance', 'db', str(source), None, 101, True, None, data),
                ('old-web', 'nextcloud', str(source), None, 102, True, None, []),
                ('old-cron', 'nextcloud-cron', str(source), None, 103, True, None, [])]

    def containers(self, *, project):
        self.assertFalse(project)
        self.check_locked()
        self.events.append(('retirement-observation', self.revision))
        if self.references_retired:
            return [('old-foreign', None, None, None, 104, False, None,
                     [{'Type': 'bind', 'Source': str(self.live / 'credentials')}])]
        return []

    def sync(self, source, dest):
        self.check_locked()
        self.events.append(('source-install', self.revision))
        shutil.copytree(source, dest, dirs_exist_ok=True)

    def readback(self, model, mounted, affected, before, generations, source):
        self.check_locked()
        if self.events[-1][0] != 'restart':
            self.assertTrue((self.state / 'journal' / 'transaction.json').exists())
        self.assertNotIn('peer', generations)
        self.events.append(('readback', tuple(affected)))
        self.clock_offset += self.advance_clock.get('readback', 0)

    def call(self, *args, staged=False):
        prefix = ['-p', STACK['project_name']]
        if not staged:
            prefix += ['-f', STACK['file_paths'][0]]
        return subprocess.run(['/bin/sh', self.launcher, *prefix, *args], capture_output=True, cwd=self.checkout,
                              env=self.env, timeout=8, check=False)

    def up(self):
        return self.call('up', '-d', *STACK['extra_args'])

    def success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_whole_budget_reserves_pull_publication_and_postchecks_before_mutation(self):
        clock = time.monotonic
        self.patch(pub.time, monotonic=lambda: clock() + self.clock_offset)
        self.stage()
        self.advance_clock['config'] = 800  # Preflight has left less than the mutation windows.
        refused = self.up()
        self.assertIn(b'insufficient_operation_budget', refused.stdout + refused.stderr)
        self.assertNotIn('pull', [event[0] for event in self.events])
        self.assertFalse((self.state / 'journal').exists())
        self.assertEqual(pub.live_file('shared').read_bytes(), b'synthetic-old')

        self.advance_clock = {'pull': 600, 'config': 60, 'up': 700, 'readback': 121}
        self.events.clear()
        interrupted = self.up()
        self.assertIn(b'operation_budget_exhausted', interrupted.stdout + interrupted.stderr)
        actions = [event[0] for event in self.events]
        self.assertLess(actions.index('backup'), actions.index('pull'))
        self.assertLess(actions.index('pull'), actions.index('up'))
        self.assertLess(actions.index('up'), actions.index('readback'))
        self.assertFalse((self.state / 'active.json').exists())
        self.assertEqual((self.state / 'journal/before/shared').read_bytes(), b'synthetic-old')

    def test_command_timeouts_share_the_request_budget_and_client_outlasts_service(self):
        with pub.time_limit(1), patch.object(pub.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'')) as run:
            pub.command(['/fake/docker'], timeout=60)
            self.assertGreater(run.call_args.kwargs['timeout'], 0)
            self.assertLessEqual(run.call_args.kwargs['timeout'], 1)
        service = (FILES / 'home-lab-publication@.service').read_text()
        hard_stop = int(service.split('RuntimeMaxSec=', 1)[1].split('min', 1)[0]) * 60
        stop_grace = int(service.split('TimeoutStopSec=', 1)[1].split('s', 1)[0])
        launcher = (FILES / 'docker-compose').read_text()
        client = int(launcher.split('--max-time ', 1)[1].split()[0])
        self.assertLess(pub.REQUEST_SECONDS, hard_stop)
        self.assertLess(hard_stop + stop_grace, client)

    def test_schedule_and_manual_deploy_share_config_gate_and_opaque_generations(self):
        procedure = next(item for item in RESOURCES['procedure'] if item['name'] == 'morning-compose-deploy')
        self.assertTrue(procedure['config']['schedule_enabled'])
        self.assertEqual((procedure['config']['schedule_format'], procedure['config']['schedule'],
                          procedure['config']['schedule_timezone']), ('Cron', '0 0 6 * * *', 'America/Los_Angeles'))
        self.assertEqual(procedure['config']['stage'][0]['executions'][0]['execution'],
                         {'type': 'DeployStack', 'params': {'stack': 'home-lab'}})
        self.assertFalse(STACK['auto_pull'])
        self.stage()
        config = self.call('config')
        self.success(config)
        self.assertEqual(json.loads(config.stdout)['services']['nextcloud'], {'image': 'example/reader:1' + PIN})
        self.assertNotIn('backup', [event[0] for event in self.events])
        self.events.clear()
        self.success(self.up())
        self.assertIn(('backup', b'/admit/strict'), self.events)
        self.assertLess([e[0] for e in self.events].index('backup'), [e[0] for e in self.events].index('pull'))
        self.assertIn(('readback', ('nextcloud', 'nextcloud-cron')), self.events)
        generations = pub.read(self.state / 'active.json')['generations']
        self.assertEqual(len(set(generations.values())), 2)
        self.assertTrue(all(len(value) == 32 for value in generations.values()))
        inode = pub.live_file('shared').stat().st_ino
        self.stage()
        self.success(self.up())
        self.assertEqual(pub.live_file('shared').stat().st_ino, inode)
        self.assertEqual(pub.read(self.state / 'active.json')['generations'], generations)
        self.stage(env_value=b'synthetic-env-change')
        self.success(self.up())
        self.assertEqual(pub.live_file('shared').stat().st_ino, inode)
        self.assertEqual(pub.read(self.state / 'active.json')['generations'], generations)
        self.assertEqual((self.live / 'production.env').read_bytes(), b'FIXTURE=synthetic-env-change\n')
        self.revision = NEXT
        self.events.clear()
        self.success(self.up())
        self.assertIn(('backup', b'/admit'), self.events)
        self.assertIn(('readback', ()), self.events)
        self.assertEqual(pub.read(self.state / 'active.json')['generations'], generations)

    def test_restart_uses_only_active_publication(self):
        self.stage()
        self.success(self.up())
        old = pub.read(self.state / 'active.json')
        current = pub.live_file('shared').stat().st_ino
        self.stage(value=b'synthetic-unpublished')
        self.events.clear()
        self.assertEqual(pub.dispatch('/app', ['-p', pub.PROJECT, 'restart'], self.check_locked), b'')
        self.assertEqual(self.events, [('backup', b'/admit/strict'), ('config', self.revision),
                                       ('restart', self.revision), ('readback', ())])
        self.assertEqual(pub.read(self.state / 'active.json'), old)
        self.assertEqual(pub.live_file('shared').stat().st_ino, current)
        self.assertEqual(pub.live_file('shared').read_bytes(), SECRET)

    def test_source_backup_and_teardown_refusals_precede_writes(self):
        self.assertIn(b'missing_selected_render', self.up().stdout)
        rendered = self.stage(revision=NEXT)
        self.assertIn(b'missing_selected_render', self.up().stdout)
        self.revision = NEXT
        self.dirty = True
        self.assertIn(b'checkout_not_clean_main', self.up().stdout)
        self.dirty = False
        rendered.joinpath('credentials', 'shared').unlink()
        self.assertIn(b'incomplete_render', self.up().stdout)
        render = self.stage()
        self.assertTrue(render.exists())
        for args in (('up', '-d', '--remove-orphans', '--force-recreate'), ('run', 'nextcloud'), ('down',)):
            self.assertIn(b'unsupported_compose_action', self.call(*args).stdout)
        self.assertNotEqual(self.call('down', staged=True).returncode, 0)
        self.events.clear()
        self.admitted = b'ADMITTED\0'
        self.assertIn(b'backup_admission_refused', self.up().stdout)
        self.assertFalse(any(event[0] in ('pull', 'up', 'source-install') for event in self.events))
        self.assertEqual(pub.live_file('shared').read_bytes(), b'synthetic-old')

    def test_lock_rechecks_backup_after_contention_and_refuses_db_value_before_install(self):
        self.stage(db_value=b'synthetic-unapproved-db-rotation')
        with self.lock.open('rb') as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            thread = threading.Thread(target=self.up)
            thread.start()
            time.sleep(0.15)
            self.assertFalse(self.events)
            self.admitted = b'REFUSED!'
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.events[-1], ('backup', b'/admit/strict'))
        self.admitted = b'ADMITTED'
        self.assertIn(b'database_rotation_requires_separate_owner', self.up().stdout)
        self.assertFalse((self.state / 'journal').exists())
        self.assertFalse(any(event[0] in ('up', 'source-install') for event in self.events))

    def test_disconnect_during_pull_preserves_the_journal_without_installing(self):
        render = self.stage()
        pulling, disconnected = threading.Event(), threading.Event()
        original_compose = self.compose

        def blocked_pull(source, env, *args, **kwargs):
            if args[0] == 'pull':
                pulling.set()
                self.assertTrue(disconnected.wait(4))
            return original_compose(source, env, *args, **kwargs)

        body = '\0'.join((str(self.checkout), '-p', pub.PROJECT, '-f', 'docker-compose.yml',
                          'up', '-d', '--remove-orphans', '')).encode()
        request = f'POST /compose HTTP/1.0\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body
        with patch.object(pub, 'compose', blocked_pull):
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    prior = os.getcwd()
                    try:
                        os.chdir(self.work)
                        client.connect('compose.sock')
                    finally:
                        os.chdir(prior)
                    client.sendall(request)
                    self.assertTrue(pulling.wait(4))
            finally:
                disconnected.set()
            # The serial fixture processes this only after the disconnected request exits.
            self.assertIn(b'nonterminal_publication', self.call('config').stdout)
        self.assertIn('publication_client_disconnected', self.refusals)
        self.assertNotIn('source-install', [event[0] for event in self.events])
        self.assertNotIn('up', [event[0] for event in self.events])
        self.assertFalse((self.state / 'current').exists())
        self.assertFalse((self.state / 'active.json').exists())
        self.assertEqual(pub.live_file('shared').read_bytes(), b'synthetic-old')
        self.assertEqual((self.state / 'journal/before/shared').read_bytes(), b'synthetic-old')
        self.assertEqual(pub.read(self.state / 'ready.json')['slot'], render.name)

    def interrupt_commit(self, phase, *, distinct=False):
        render = self.stage()
        later = self.stage(value=b'synthetic-later', record=False) if distinct else None
        marker = 'synthetic interruption ' + phase
        journal, ready_path = self.state / 'journal', self.state / 'ready.json'
        active_path = self.state / 'active.json'
        sync, remove = pub.fsync_dir, shutil.rmtree

        def stop_at_sync(path):
            if path == self.state and active_path.exists():
                if phase == 'active-replacement' and journal.exists():
                    raise OSError(marker)
                if phase == 'journal-rename' and not journal.exists() and pub.read(ready_path, {}).get('slot') == render.name:
                    self.check_locked()
                    if distinct:
                        # Same revision, different slot: revision alone cannot pair readiness.
                        pub.put(ready_path, {'format': pub.FORMAT, 'revision': REVISION, 'slot': later.name})
                    raise OSError(marker)
                if phase == 'readiness-unlink' and not ready_path.exists():
                    raise OSError(marker)
            sync(path)

        def stop_at_remove(path, *args, **kwargs):
            if phase == 'slot-delete' and path == render:
                (render / 'manifest.json').unlink()
                raise OSError(marker)
            if phase == 'terminal-delete' and Path(path).name.startswith('committed-'):
                (path / 'transaction.json').unlink()
                raise OSError(marker)
            return remove(path, *args, **kwargs)

        with patch.object(pub, 'fsync_dir', stop_at_sync), patch.object(shutil, 'rmtree', stop_at_remove):
            self.assertIn(marker.encode(), self.up().stdout)
        active = pub.read(active_path)
        terminal = self.state / ('committed-' + active['transaction'])
        evidence = journal if phase == 'active-replacement' else terminal
        self.assertEqual((evidence / 'before/shared').read_bytes(), b'synthetic-old')
        if phase in ('active-replacement', 'journal-rename'):
            self.assertEqual(pub.read(ready_path)['slot'], (later or render).name)
        else:
            self.assertFalse(ready_path.exists())
        inode = pub.live_file('shared').stat().st_ino
        self.events.clear()
        self.success(self.call('config'))
        self.assertTrue(evidence.exists(), 'config must leave finalization for full Deploy')
        self.assertIn(b'publication_finalization_pending', self.call('pull').stdout)
        with self.assertRaisesRegex(pub.Refused, 'nonterminal_publication'):
            pub.record_render(REVISION, render.name)
        with self.assertRaisesRegex(pub.Refused, 'nonterminal_publication'):
            pub.restart(self.check_locked)
        self.revision = NEXT
        self.assertIn(b'checkout_not_clean_main', self.up().stdout)
        self.assertTrue(evidence.exists(), 'different revision must not discard the committed transaction')
        self.revision = REVISION
        self.success(self.up())
        self.assertNotIn('backup', [event[0] for event in self.events])
        self.assertFalse(any(event[0] in ('pull', 'up', 'source-install', 'readback') for event in self.events))
        self.assertEqual(pub.read(active_path), active)
        self.assertEqual(pub.live_file('shared').stat().st_ino, inode)
        self.assertFalse(evidence.exists())
        self.assertFalse(render.exists())
        if distinct:
            self.assertEqual(pub.read(ready_path)['slot'], later.name)
            self.assertEqual((later / 'credentials/shared').read_bytes(), b'synthetic-later')
        else:
            self.assertFalse(ready_path.exists())

    def test_finalizes_after_active_record_replacement(self):
        self.interrupt_commit('active-replacement')

    def test_finalizes_after_journal_rename_before_readiness_unlink(self):
        self.interrupt_commit('journal-rename')

    def test_finalization_preserves_a_distinct_ready_slot_at_the_same_revision(self):
        self.interrupt_commit('journal-rename', distinct=True)

    def test_image_only_commit_does_not_consume_a_ready_candidate(self):
        self.stage()
        self.success(self.up())
        candidate = self.stage(revision='c' * 40, value=b'synthetic-future-render')
        self.revision = NEXT
        sync = pub.fsync_dir

        def stop_after_rename(path):
            if path == self.state and list(self.state.glob('committed-*')):
                raise OSError('synthetic interrupted routine commit')
            sync(path)

        with patch.object(pub, 'fsync_dir', stop_after_rename):
            self.assertIn(b'synthetic interrupted routine commit', self.up().stdout)
        self.assertIn(('backup', b'/admit'), self.events)
        self.assertIsNone(pub.read(self.state / 'active.json')['slot'])
        self.events.clear()
        self.success(self.up())
        self.assertEqual(self.events, [('selected', NEXT)])
        self.assertEqual(pub.read(self.state / 'ready.json')['slot'], candidate.name)
        self.assertEqual((candidate / 'credentials/shared').read_bytes(), b'synthetic-future-render')

    def test_finalizes_after_readiness_unlink(self):
        self.interrupt_commit('readiness-unlink')

    def test_finalizes_after_partial_slot_removal(self):
        self.interrupt_commit('slot-delete')

    def test_finalizes_after_partial_terminal_removal(self):
        self.interrupt_commit('terminal-delete')

    def test_interrupted_retry_reuses_inode_and_generations_and_checks_retired_mounts(self):
        self.stage()
        self.success(self.up())
        self.retire, self.revision = True, NEXT
        self.stage(value=b'synthetic-next')
        self.fail_up = True
        result = self.up()
        self.assertIn(b'compose_up_failed', result.stdout)
        self.assertIn(b'nonterminal_publication', self.up().stdout)
        journal = self.state / 'journal'
        before = journal / 'before' / 'shared'
        self.assertEqual(before.read_bytes(), SECRET)
        self.assertEqual(before.stat().st_mode & 0o777, 0o600)
        pending = pub.read(journal / 'transaction.json')['generations']
        inode = pub.live_file('shared').stat().st_ino
        self.fail_up = False
        pub.put(journal / 'resume.json', NEXT)
        self.references_retired = True
        self.assertIn(b'retired_file_still_mounted', self.up().stdout)
        self.assertTrue(pub.live_file('old').exists())
        self.references_retired = False
        self.success(self.up())
        self.assertEqual(pub.live_file('shared').stat().st_ino, inode)
        self.assertEqual(pub.read(self.state / 'active.json')['generations'], pending)
        self.assertFalse(pub.live_file('old').exists())
        self.assertTrue(pub.live_file('untracked').exists())
        self.assertFalse(journal.exists())


class NativeComposePublicationModel(unittest.TestCase):
    def test_checked_in_include_mounts_and_native_label_merge(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='publication-model-'))).resolve()
        bindings_file = ROOT / 'services/credentials.json'
        declared = json.loads(bindings_file.read_bytes())
        env = work / 'production.env'
        env.write_text((ROOT / 'services/config.env').read_text() + '\n' + ''.join(
            f'{key}=SYNTHETIC_{key}\n' for key in declared['sops_environment_keys']) +
            'VAULTWARDEN_SSO_CLIENT_ID=synthetic\nHERMES_DASHBOARD_OIDC_CLIENT_SECRET=synthetic\nCLI_PROXY_API_KEY=synthetic\n')
        plugin = Path.home() / '.docker/cli-plugins/docker-compose'
        cli = [str(plugin)] if plugin.is_file() else ['docker', 'compose']
        guard = {'PATH': os.environ['PATH'], 'HOME': str(work), 'DOCKER_HOST': 'unix://' + str(work / 'not-a-daemon.sock'),
                 'TMPDIR': str(work)}
        overlay = work / 'generation.json'
        overlay.write_text(json.dumps({'services': {'nextcloud': {'labels': {pub.LABEL: 'opaque'}}}}))
        args = [*cli, '-p', pub.PROJECT, '--project-directory', str(ROOT), '--env-file', str(env), '-f', str(ROOT / 'docker-compose.yml')]
        def model(*args_extra):
            result = subprocess.run([*args, *args_extra], env=guard, capture_output=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, 'native Compose config refused the synthetic model')
            return json.loads(result.stdout)
        config_args = ('config', '--format', 'json', '--no-env-resolution')
        plain = model(*config_args)
        static = model(*config_args, '--no-interpolate')
        published = model('-f', str(overlay), *config_args)
        self.assertEqual(pub.service_projection(plain), pub.service_projection(static))
        files = pub.manifest(bindings_file.read_bytes())
        self.assertEqual(pub.bindings(plain, ROOT, files), pub.bindings(published, ROOT, files, installed=True))
        mounted = pub.bindings(plain, ROOT, files)
        for service in ('nextcloud', 'nextcloud-cron'):
            self.assertIn(('credential', 'nextcloud-smtp-password', '/run/secrets/nextcloud_smtp_password'), mounted[service])
        self.assertEqual(published['services']['nextcloud']['labels'][pub.LABEL], 'opaque')
        self.assertNotIn(pub.LABEL, published['services']['nextcloud-cron'].get('labels', {}))


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main()
