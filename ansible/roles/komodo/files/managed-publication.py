#!/usr/bin/python3 -B
"""Guard Komodo's native Compose invocations on the Docker host."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

import yaml

from compose_credential_inputs import (
    COMMIT, IMAGE, InputRefusal, archive_tree, clean_checkout, command_timeout, git, included_files,
    match, operation_deadline, private_object_store,
)

STATE = Path('/var/lib/home-lab/publication')
PREDECESSOR = Path('/etc/komodo/stacks/home-lab')
CHECKOUT = PREDECESSOR / 'selected'
LOCK = Path('/var/lib/home-lab/host.lock')
LIVE = Path('/etc/docker-compose')
BACKUP = '/run/home-lab-backup-admission/admission.sock'
PROJECT = 'docker-compose'
FORMAT = 1
ACTIVE_FIELDS = ('format', 'transaction', 'revision', 'slot', 'bound', 'files', 'generations')
OWNER = 0
LABEL = 'io.home-lab.credential-generation'
NEXTCLOUD_SECRET = 'nextcloud-oidc-client-secret'
NEXTCLOUD_MOUNT = '/run/secrets/nextcloud_oidc_client_secret'
NEXTCLOUD_OCC = ['php', '/var/www/html/occ']
NEXTCLOUD_SECRET_PROBE = r'''
$identifier = $argv[1];
$secretPath = $argv[2];
require "/var/www/html/lib/base.php";
$desired = trim((string)@file_get_contents($secretPath));
if ($desired === "") { exit(2); }
$db = \OC::$server->get(\OCP\IDBConnection::class);
$crypto = \OC::$server->get(\OCP\Security\ICrypto::class);
$qb = $db->getQueryBuilder();
$qb->select("client_secret")
  ->from("user_oidc_providers")
  ->where($qb->expr()->eq("identifier", $qb->createNamedParameter($identifier)));
$res = $qb->executeQuery();
$row = $res->fetch();
$res->closeCursor();
if (!is_array($row) || !isset($row["client_secret"])) { exit(1); }
try { $current = $crypto->decrypt((string)$row["client_secret"]); } catch (\Throwable $e) { exit(1); }
exit(hash_equals($current, $desired) ? 0 : 1);
'''
AUTHENTIK_DESIRED = 'infrastructure/tofu/authentik/desired.json'
# Per socket request. systemd has a later hard stop; the launcher outlasts both.
REQUEST_SECONDS = 2370
LOCK_SECONDS = 300
# Bound Nextcloud's observation and exec together below Backup's 300s Host lock wait.
NEXTCLOUD_SECONDS = 120
PULL_SECONDS = 600
PREPARE_SECONDS = 120
INSTALL_SECONDS = 150
UP_SECONDS = 720
POSTCHECK_SECONDS = 120
RESTART_SECONDS = 180
RESTART_POSTCHECK_SECONDS = 180
DOCKER = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LANG': 'C', 'GIT_NO_LAZY_FETCH': '1'}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*')
DB_FILES = {
    'authentik-db-password': 'AUTHENTIK_DB_PASSWORD',
    'bookorbit-pg-password': 'BOOKORBIT_DB_PASSWORD',
    'bookorbit-pg-app-password': 'BOOKORBIT_DB_PASSWORD',
    'nextcloud-mysql-password': 'NEXTCLOUD_DB_PASSWORD',
    'nextcloud-mariadb-root-password': 'NEXTCLOUD_DB_ROOT_PASSWORD',
}


class Refused(Exception):
    """Only fixed diagnostic codes cross the Komodo or Ansible boundary."""


def require(condition, code):
    if not condition:
        raise Refused(code)


def reserve(seconds):
    require(operation_deadline.get() - time.monotonic() > seconds, 'insufficient_operation_budget')


@contextmanager
def time_limit(seconds):
    token = operation_deadline.set(min(operation_deadline.get(), time.monotonic() + seconds))
    try:
        yield
    finally:
        operation_deadline.reset(token)


def command(argv, *, data=None, cwd=None, timeout=60, error='native_command_failed'):
    options = {'stdin': subprocess.DEVNULL} if data is None else {'input': data}
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=ENV, cwd=cwd, timeout=command_timeout(timeout), check=False, **options)
    require(result.returncode == 0, error)
    return result.stdout


def docker(*args, **kwargs):
    return command([*DOCKER, *args], **kwargs)


def compose(source, env, *args, overlay=None, timeout=60, error='compose_failed'):
    files = ['-f', str(source / 'docker-compose.yml')]
    if overlay:
        files += ['-f', str(overlay)]
    return docker('compose', '-p', PROJECT, '--project-directory', str(source), '--env-file', str(env),
                  *files, *args, cwd=source, timeout=timeout, error=error)


def fsync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atom(path, data, mode=0o600, group=0):
    with tempfile.NamedTemporaryFile(prefix='.publication-', dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), OWNER, group)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            tmp.replace(path)
            fsync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def put(path, value):
    atom(path, json.dumps(value, sort_keys=True).encode())


def read(path, default=None):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def protected(path, mode, *, directory=False, group=0):
    info = path.lstat()
    predicate = stat.S_ISDIR if directory else stat.S_ISREG
    require(predicate(info.st_mode) and info.st_uid == OWNER and info.st_gid == group
            and stat.S_IMODE(info.st_mode) == mode and (directory or info.st_nlink == 1), 'unsafe_publication_path')


@contextmanager
def ownership():
    protected(LOCK, 0o600)
    with LOCK.open('rb') as lock:
        deadline = time.monotonic() + command_timeout(LOCK_SECONDS)
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < deadline, 'host_lock_timeout')
                time.sleep(0.2)
        require(os.path.samestat(os.fstat(lock.fileno()), LOCK.lstat()), 'host_lock_replaced')
        protected(STATE, 0o700, directory=True)
        yield


def backup(admission):
    route = {'routine': '/admit', 'strict': '/admit/strict'}[admission]
    reply = command(['/usr/bin/curl', '-q', '--noproxy', '*', '--unix-socket', BACKUP, '--http1.0',
                     '--connect-timeout', '2', '--max-time', '25', '--silent', '--fail', '--max-filesize', '8',
                     '--write-out', '%{response_code} %{size_download}', 'http://localhost' + route],
                    timeout=27, error='backup_admission_refused')
    require(reply == b'ADMITTED200 8', 'backup_admission_refused')


def manifest(data):
    result = {}
    for item in json.loads(data)['files']:
        path = Path(item['path'])
        require(path.parent == LIVE / 'credentials' and NAME.fullmatch(path.name)
                and str(path) == item['path'] and path.name not in result and path.name != 'production.env'
                and item['owner'] == '0' and re.fullmatch(r'[0-9]{1,5}', item['group'])
                and item['mode'] in ('0400', '0440', '0600'), 'invalid_credential_manifest')
        template = item.get('template')
        require((('key' in item) != ('template' in item)) and (
            template is None or (template.startswith('services/data/') and template.endswith('.j2')
                                 and '..' not in PurePosixPath(template).parts)), 'invalid_credential_manifest')
        result[path.name] = [int(item['mode'], 8), int(item['group'])]
        if path.name in DB_FILES or item.get('key') in DB_FILES.values():
            require(path.name in DB_FILES and item.get('key') == DB_FILES[path.name]
                    and item.get('source', 'production') == 'production' and 'template' not in item,
                    'database_binding_change')
    require(set(DB_FILES) <= result.keys(), 'database_binding_change')
    return result


def slot(name):
    require(re.fullmatch(r'stage\.[A-Za-z0-9_]+', name), 'invalid_render_slot')
    return STATE / name


def check_slot(directory, expected=None):
    protected(directory, 0o700, directory=True)
    for name in ('manifest.json', 'production.env'):
        protected(directory / name, 0o600)
    data = (directory / 'manifest.json').read_bytes()
    require(expected is None or data == expected, 'render_manifest_skew')
    files = manifest(data)
    credentials = directory / 'credentials'
    protected(credentials, 0o700, directory=True)
    require({file.name for file in credentials.iterdir()} == files.keys()
            and {file.name for file in directory.iterdir()} == {'credentials', 'manifest.json', 'production.env'},
            'incomplete_render')
    for name, (mode, group) in files.items():
        protected(credentials / name, mode, group=group)
    return files


def publication_pending():
    return (STATE / 'journal').exists() or next(STATE.glob('committed-*'), None) is not None


def record_render(revision, name):
    require(COMMIT.fullmatch(revision), 'exact_render_revision_required')
    with ownership():
        require(not publication_pending(), 'nonterminal_publication')
        directory = slot(name)
        check_slot(directory)
        for path in directory.rglob('*'):
            if path.is_file():
                with path.open('rb') as stream:
                    os.fsync(stream.fileno())
        fsync_dir(directory / 'credentials')
        fsync_dir(directory)
        prior = read(STATE / 'ready.json')
        put(STATE / 'ready.json', {'format': FORMAT, 'revision': revision, 'slot': name})
        if prior and prior['slot'] != name:
            shutil.rmtree(slot(prior['slot']))


def live_file(name):
    return LIVE / ('production.env' if name == 'production.env' else 'credentials/' + name)


def observed_file(path, absent=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if absent:
            return None
        raise
    require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in (0o400, 0o440, 0o600), 'unsafe_live_file')
    return stat.S_IMODE(info.st_mode), info.st_gid, path.read_bytes()


def validate_source(source):
    require(not any(path.name == '.env' for path in source.rglob('.env')), 'implicit_source_environment')
    root = (source / 'docker-compose.yml').read_bytes()
    for name in included_files(root):
        document = yaml.safe_load((source / os.fsdecode(name)).read_bytes())
        require('include' not in document and all(
            not set(definition).intersection({'extends', 'build', 'env_file', 'label_file', 'develop'})
            for definition in document['services'].values()), 'unsupported_source_dependency')


def config(source, env, overlay=None, *, interpolate=True):
    options = [] if interpolate else ['--no-interpolate']
    return json.loads(compose(source, env, 'config', '--format', 'json', '--no-env-resolution', *options, overlay=overlay))


def service_projection(model):
    services = {}
    for name, service in model['services'].items():
        require(NAME.fullmatch(name) and IMAGE.fullmatch(service['image']), 'unsupported_service_model')
        safe = {'image': service['image']}
        if 'container_name' in service:
            require(NAME.fullmatch(service['container_name']), 'unsupported_service_model')
            safe['container_name'] = service['container_name']
        replicas = service.get('deploy', {}).get('replicas', 1)
        require(type(replicas) is int and 1 <= replicas <= 100, 'unsupported_service_model')
        if replicas != 1:
            safe['deploy'] = {'replicas': replicas}
        services[name] = safe
    require(services, 'empty_service_model')
    return {'services': services}


def bindings(model, source, files, *, installed=False):
    managed = LIVE / 'credentials'
    mounted = {}
    for service, definition in model['services'].items():
        require(installed or LABEL not in definition.get('labels', {}), 'reserved_generation_label')
        entries = []
        for secret in definition.get('secrets', []):
            item = model['secrets'][secret['source']]
            require('file' in item, 'unsupported_compose_secret')
            target = secret.get('target', secret['source'])
            entries.append((item['file'], target if target.startswith('/') else '/run/secrets/' + target, True))
        for volume in definition.get('volumes', []):
            if volume['type'] == 'bind':
                entries.append((volume['source'], volume['target'], volume.get('read_only', False)))
        require(not definition.get('configs') and not definition.get('env_file'), 'unsupported_compose_file_delivery')
        for file, target, readonly in entries:
            path, destination = Path(file), PurePosixPath(target)
            require(path.is_absolute() and '..' not in path.parts, 'unsafe_mount_source')
            if path.is_relative_to(source):
                key = str(path.relative_to(source))
                require(path.exists(), 'missing_source_bind')
                kind = 'source'
            elif path.parent == managed:
                require(path.name in files, 'undeclared_managed_mount')
                key, kind = path.name, 'credential'
            else:
                require(all(not path.is_relative_to(root) and not root.is_relative_to(path)
                            for root in (LIVE, PREDECESSOR, CHECKOUT, STATE)), 'unsafe_managed_mount')
                continue
            require(readonly and destination.is_absolute() and '..' not in destination.parts, 'unsafe_managed_mount')
            mounted.setdefault(service, []).append((kind, key, str(destination)))
    require({name for entries in mounted.values() for kind, name, _ in entries if kind == 'credential'} == files.keys(),
            'unused_managed_file')
    return mounted


def containers(*, project=True):
    ids = docker('ps', '-aq', *(['--filter', 'label=com.docker.compose.project=' + PROJECT] if project else [])).decode().splitlines()
    if not ids:
        return []
    require(all(re.fullmatch(r'[0-9a-f]{12,64}', value) for value in ids), 'docker_observation_failed')
    fmt = ('{{json .Id}}\t{{json (index .Config.Labels "com.docker.compose.service")}}\t'
           '{{json (index .Config.Labels "com.docker.compose.project.working_dir")}}\t'
           '{{json (index .Config.Labels "' + LABEL + '")}}\t{{.State.Pid}}\t{{.State.Running}}\t'
           '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}\t{{json .Mounts}}')
    result = []
    for row in docker('inspect', '--format', fmt, *ids).decode().splitlines():
        cid, service, directory, generation, pid, running, health, mounts = map(json.loads, row.split('\t'))
        result.append((cid, service, directory, generation, pid, running, health, mounts or []))
    require(len(result) == len(ids), 'docker_observation_failed')
    return result


def observe(source):
    existing = containers()
    require(existing and all(item[2] in (str(PREDECESSOR), str(source)) for item in existing), 'compose_ownership_unproved')
    return existing


def bind_matches(item, host, target):
    matches = [mount for mount in item[-1] if mount['Destination'] == target]
    if (len(matches) != 1 or matches[0]['Type'] != 'bind' or matches[0]['RW']
            or matches[0]['Source'] != str(host) or item[4] <= 0):
        return False
    try:
        actual = Path(f'/proc/{item[4]}/root') / target.lstrip('/')
        return os.path.samestat(actual.stat(), host.stat()) and (
            not host.is_file() or actual.read_bytes() == host.read_bytes())
    except OSError:
        return False


def check_readback(model, mounted, affected, before, generations, source):
    current = observe(source)
    services = service_projection(model)['services']
    require({item[1] for item in current} == services.keys(), 'running_service_set_mismatch')
    for name in services:
        instances = [item for item in current if item[1] == name]
        require(len(instances) == services[name].get('deploy', {}).get('replicas', 1), 'replica_count_mismatch')
        for item in instances:
            cid, service, _, generation, pid, running, health, _ = item
            require(running and pid > 0 and health in (None, 'healthy'), 'compose_health_failed')
            if service in affected:
                require(generation == generations[service] and cid not in before, 'consumer_not_recreated')
            for kind, key, target in mounted.get(service, []):
                host = live_file(key) if kind == 'credential' else source / key
                # The running mount namespace provides the inode and bytes, not the host-side path label.
                require(bind_matches(item, host, target), 'consumer_readback_mismatch')
    require({(item[0], item[4]) for item in observe(source)} == {(item[0], item[4]) for item in current},
            'compose_observation_changed')


def database_bindings(mounted, existing):
    desired = {(service, str(live_file(key)), target) for service, entries in mounted.items()
               for kind, key, target in entries if kind == 'credential' and key in DB_FILES}
    sources = {str(live_file(name)) for name in DB_FILES}
    actual = {(item[1], mount['Source'], mount['Destination']) for item in existing for mount in item[-1]
              if mount['Type'] == 'bind' and mount['Source'] in sources}
    require(actual == desired, 'database_binding_change')


def tracked_files(root):
    return {str(path.relative_to(root)): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in root.rglob('*') if path.is_file() and not path.is_symlink()}


def tree_sync(source, target):
    command(['/usr/bin/rsync', '--recursive', '--perms', '--checksum', '--delay-updates', '--delete-delay',
             '--fsync', str(source) + '/', str(target) + '/'], error='source_install_failed')
    for directory in [target, *(p for p in target.rglob('*') if p.is_dir())]:
        fsync_dir(directory)


def prepare(revision, selected, model, mounted, files, render, active, old, source, existing):
    credential_changes = {}
    if render:
        for name in ['production.env', *files]:
            predecessor = observed_file(live_file(name), absent=True)
            require(predecessor is None or not active or name in old or name == 'production.env', 'unowned_credential_collision')
            candidate = observed_file(render / ('production.env' if name == 'production.env' else 'credentials/' + name))
            if predecessor != candidate:
                require(name not in DB_FILES, 'database_rotation_requires_separate_owner')
                credential_changes[name] = predecessor
    retirees = set(old) - files.keys()
    for name in retirees:
        credential_changes[name] = observed_file(live_file(name), absent=True)
    prior_source, next_source = tracked_files(source), tracked_files(selected)
    changed_source = {path for path in prior_source.keys() | next_source.keys()
                      if prior_source.get(path) != next_source.get(path)}
    affected = set()
    for service, entries in mounted.items():
        predecessors = [item for item in existing if item[1] == service]
        for kind, name, target in entries:
            host = live_file(name) if kind == 'credential' else source / name
            changed = name in credential_changes if kind == 'credential' else any(
                path == name or path.startswith(name + '/') for path in changed_source)
            drift = any(not bind_matches(item, host, target) for item in predecessors)
            require(not drift or kind != 'credential' or name not in DB_FILES, 'database_mount_unproved')
            if changed or drift:
                affected.add(service)
    generations = {svc: value for svc, value in active.get('generations', {}).items() if svc in model['services']}
    generations.update({svc: uuid.uuid4().hex for svc in affected})
    plan = {'format': FORMAT, 'transaction': uuid.uuid4().hex, 'revision': revision, 'slot': render.name if render else None,
            'credentials': sorted(credential_changes.keys() - retirees),
            'retired': sorted(retirees), 'affected': sorted(affected), 'generations': generations,
            'before_ids': [item[0] for item in existing if item[1] in affected],
            'bound': revision if render else active['bound'], 'files': files}
    with tempfile.TemporaryDirectory(prefix='prepare-', dir=STATE) as tmp:
        journal = Path(tmp) / 'journal'
        journal.mkdir(mode=0o700)
        before = journal / 'before'
        before.mkdir(mode=0o700)
        for name, predecessor in credential_changes.items():
            if predecessor is not None:
                mode, group, data = predecessor
                atom(before / name, data, mode, group)
        put(journal / 'before.json', {name: value[:2] if value else None for name, value in credential_changes.items()})
        if source.exists():
            (journal / 'source').mkdir()
            tree_sync(source, journal / 'source')
        put(journal / 'transaction.json', plan)
        journal.rename(STATE / 'journal')
        fsync_dir(STATE)
        fsync_dir(Path(tmp))
        return plan


def overlay(path, model, generations):
    put(path, {'services': {name: {'labels': {LABEL: generation}} for name, generation in generations.items()
                            if name in model['services']}})


def committed_journal(active, journal):
    """Identify cleanup work even if recursive deletion was already interrupted."""
    terminals = list(STATE.glob('committed-*'))
    transaction = active.get('transaction')
    if not terminals and not (journal and transaction and journal.get('transaction') == transaction):
        return None
    require(transaction and re.fullmatch(r'[0-9a-f]{32}', transaction), 'publication_commit_mismatch')
    if terminals:
        terminal = STATE / ('committed-' + transaction)
        require(terminals == [terminal] and not (STATE / 'journal').exists(), 'publication_commit_mismatch')
        protected(terminal, 0o700, directory=True)
        return terminal
    require(active == {key: journal[key] for key in ACTIVE_FIELDS}, 'publication_commit_mismatch')
    return STATE / 'journal'


def finalize_commit(active, committed):
    # The active record is the commit point. Persist it before moving the journal,
    # and persist the terminal marker before consuming readiness or before-images.
    fsync_dir(STATE)
    if committed == STATE / 'journal':
        terminal = STATE / ('committed-' + active['transaction'])
        committed.rename(terminal)
        fsync_dir(STATE)
        committed = terminal
    if active['slot'] is not None:
        render = slot(active['slot'])
        ready_path = STATE / 'ready.json'
        ready = read(ready_path, {})
        if ready.get('slot') == render.name:
            require(ready == {'format': FORMAT, 'revision': active['revision'], 'slot': render.name},
                    'publication_commit_render_mismatch')
            ready_path.unlink()
        # An absent ready record may be the result of an interrupted unlink.
        fsync_dir(STATE)
        if render.exists():
            shutil.rmtree(render)
        fsync_dir(STATE)
    shutil.rmtree(committed)
    fsync_dir(STATE)


def deploy(action, check_connected):
    with ownership(), tempfile.TemporaryDirectory(prefix='git-inputs-', dir=STATE) as tmp:
        objects = Path(tmp) / 'objects.git'
        journal_dir = STATE / 'journal'
        journal = read(journal_dir / 'transaction.json')
        active = read(STATE / 'active.json', {})
        ready = read(STATE / 'ready.json', {})
        require(all(not record or record.get('format') == FORMAT for record in (journal, active, ready)),
                'publication_format_mismatch')
        require(not journal_dir.exists() or journal, 'nonterminal_publication')
        committed = committed_journal(active, journal)
        if committed:
            require(action in ('config', 'up'), 'publication_finalization_pending')
        elif journal:
            require(action in ('config', 'up') and read(journal_dir / 'resume.json') == journal['revision'],
                    'nonterminal_publication')
        require(CHECKOUT.resolve() == CHECKOUT, 'checkout_path_mismatch')
        expected = active['revision'] if committed else journal['revision'] if journal else None
        private_object_store(CHECKOUT, objects)
        revision = clean_checkout(CHECKOUT, objects, expected)
        if committed and action == 'up':
            finalize_commit(active, committed)
            return b''
        # Komodo may run config before retrying up. Project the committed source
        # without clearing the marker that makes up a finalization-only retry.
        render = slot(ready['slot']) if not committed and ready.get('revision') == revision else None
        require(committed or not journal or (render.name if render else None) == journal['slot'], 'resume_render_mismatch')
        protected(LIVE, 0o700, directory=True)
        protected(LIVE / 'credentials', 0o700, directory=True)
        source = STATE / 'current'
        if not render:
            require(active, 'missing_selected_render')
            git(objects, 'merge-base', '--is-ancestor', active['bound'], revision)
            match(objects, active['bound'], revision, allow_image_only=True)
        if action != 'config':
            backup('strict' if render else 'routine')
        with tempfile.TemporaryDirectory(prefix='selected-', dir=STATE) as tmp:
            selected = Path(tmp) / 'source'
            selected.mkdir(mode=0o700)
            archive_tree(objects, revision, selected)
            validate_source(selected)
            manifest_data = (selected / 'services/credentials.json').read_bytes()
            files = check_slot(render, manifest_data) if render else manifest(manifest_data)
            if not render:
                require(files == active['files'], 'active_manifest_skew')
                for name, (mode, group) in files.items():
                    protected(live_file(name), mode, group=group)
            env = (render or LIVE) / 'production.env'
            protected(env, 0o600)
            model = config(selected, env)
            mounted = bindings(model, selected, files)
            if action == 'config':
                safe = service_projection(config(selected, env, interpolate=False))
                require(safe == service_projection(model), 'dynamic_service_metadata')
                return json.dumps(safe).encode()
            existing = observe(source)
            database_bindings(mounted, existing)
            publish_seconds = INSTALL_SECONDS + UP_SECONDS + POSTCHECK_SECONDS
            reserve(PULL_SECONDS + (PREPARE_SECONDS + publish_seconds if action == 'up' else 0))
            compose(selected, env, 'pull', '--quiet', timeout=PULL_SECONDS, error='compose_pull_failed')
            if action == 'pull':
                return b''
            with time_limit(PREPARE_SECONDS):
                require(clean_checkout(CHECKOUT, objects, expected) == revision, 'checkout_changed')
                if not journal:
                    journal = prepare(revision, selected, model, mounted, files, render, active, active.get('files', {}), source, existing)
                proposed = Path(tmp) / 'generation.json'
                overlay(proposed, model, journal['generations'])
                merged = config(selected, env, proposed)
                require(bindings(merged, selected, files, installed=True) == mounted
                        and service_projection(merged) == service_projection(model), 'compose_overlay_mismatch')
                command_timeout(60)
            reserve(publish_seconds)
            # Do not start live writes for an already disconnected client. Leave
            # the journal intact; once installation starts, disconnect is not cancellation.
            check_connected()
            with time_limit(INSTALL_SECONDS):
                source.mkdir(mode=0o700, exist_ok=True)
                protected(source, 0o700, directory=True)
                tree_sync(selected, source)
                for name in journal['credentials']:
                    command_timeout(60)
                    path = render / ('production.env' if name == 'production.env' else 'credentials/' + name)
                    mode, group, data = observed_file(path)
                    if observed_file(live_file(name), absent=True) != (mode, group, data):
                        atom(live_file(name), data, mode, group)
                labels = STATE / 'generation.json'
                overlay(labels, model, journal['generations'])
                final = config(source, LIVE / 'production.env', labels)
                require(bindings(final, source, files, installed=True) == mounted
                        and service_projection(final) == service_projection(model) and all(
                    definition.get('labels', {}).get(LABEL) == journal['generations'].get(svc)
                    for svc, definition in final['services'].items()), 'compose_overlay_mismatch')
                command_timeout(60)
            reserve(UP_SECONDS + POSTCHECK_SECONDS)
            compose(source, LIVE / 'production.env', 'up', '-d', '--remove-orphans', '--pull', 'never',
                    '--no-build', '--wait', '--wait-timeout', '600', overlay=labels, timeout=UP_SECONDS, error='compose_up_failed')
            with time_limit(POSTCHECK_SECONDS):
                check_readback(model, mounted, journal['affected'], journal['before_ids'], journal['generations'], source)
                if journal['retired']:
                    mounted_paths = {Path(mount['Source']) for item in containers(project=False) for mount in item[-1]
                                     if mount['Type'] == 'bind'}
                    require(not any(live_file(name).is_relative_to(path) for name in journal['retired']
                                    for path in mounted_paths), 'retired_file_still_mounted')
                    for name in journal['retired']:
                        command_timeout(60)
                        path = live_file(name)
                        path.unlink(missing_ok=True)
                        fsync_dir(path.parent)
                command_timeout(60)
                active = {key: journal[key] for key in ACTIVE_FIELDS}
                put(STATE / 'active.json', active)
            finalize_commit(active, journal_dir)
            return b''


def restart(check_connected):
    with ownership():
        require(not publication_pending(), 'nonterminal_publication')
        active = read(STATE / 'active.json')
        require(active and active.get('format') == FORMAT, 'missing_active_publication')
        backup('strict')
        source = STATE / 'current'
        with tempfile.TemporaryDirectory(prefix='restart-source-', dir=STATE) as tmp:
            prior = Path(tmp) / 'tree'
            objects = Path(tmp) / 'objects.git'
            prior.mkdir()
            private_object_store(CHECKOUT, objects)
            archive_tree(objects, active['revision'], prior)
            require(tracked_files(prior) == tracked_files(source), 'active_source_drift')
        protected(LIVE, 0o700, directory=True)
        protected(LIVE / 'credentials', 0o700, directory=True)
        protected(LIVE / 'production.env', 0o600)
        for name, (mode, group) in active['files'].items():
            protected(live_file(name), mode, group=group)
        env, labels = LIVE / 'production.env', STATE / 'generation.json'
        model = config(source, env, labels)
        mounted = bindings(model, source, active['files'], installed=True)
        existing = observe(source)
        database_bindings(mounted, existing)
        reserve(RESTART_SECONDS + RESTART_POSTCHECK_SECONDS)
        check_connected()
        compose(source, env, 'restart', overlay=labels, timeout=RESTART_SECONDS, error='compose_restart_failed')
        with time_limit(RESTART_POSTCHECK_SECONDS):
            while True:
                try:
                    check_readback(model, mounted, (), (), active['generations'], source)
                    return b''
                except Refused as exc:
                    if str(exc) != 'compose_health_failed':
                        raise
                    time.sleep(command_timeout(2))


def nextcloud_command(args, client_id, discovery):
    mismatch = 'nextcloud_native_identity_or_path_mismatch'
    if args[:1] == ['verify']:
        require(args[1:] == [discovery, NEXTCLOUD_MOUNT], mismatch)
        return []
    if args[:1] == ['probe-secret']:
        require(len(args) == 3 and NAME.fullmatch(args[1]) and args[2] == NEXTCLOUD_MOUNT, mismatch)
        return ['php', '-r', NEXTCLOUD_SECRET_PROBE, '--', args[1], NEXTCLOUD_MOUNT]
    if args[:1] == ['curl']:
        require(args == ['curl', '--fail', '--silent', '--show-error', '--connect-timeout', '10',
                         '--max-time', '20', '--output', '/dev/null', discovery], mismatch)
    else:
        require(args[:2] == NEXTCLOUD_OCC and len(args) >= 3 and args[2] in (
            'user_oidc:provider', 'app:list', 'app:install', 'app:enable', 'config:system:get',
            'config:system:set', 'config:app:get', 'config:app:set'), 'unsupported_nextcloud_command')
        if args[2] == 'user_oidc:provider':
            require(len(args) >= 5 and NAME.fullmatch(args[3]), mismatch)
            if args[4:] != ['--output=json']:
                bound = {'--clientid': client_id, '--clientsecret-file': NEXTCLOUD_MOUNT, '--discoveryuri': discovery}
                optional = {'--postlogouturi', '--scope', '--mapping-uid', '--mapping-display-name', '--mapping-email',
                            '--mapping-groups', '--unique-uid', '--group-provisioning', '--group-whitelist-regex',
                            '--group-restrict-login-to-whitelist'}
                options = {}
                for argument in args[4:]:
                    key, separator, value = argument.partition('=')
                    require(separator and key not in options and (key in bound or key in optional), mismatch)
                    options[key] = value
                require(all(options.get(key) == value for key, value in bound.items()), mismatch)
    return args


def nextcloud_oidc(revision, client_id, slug, args):
    # Run each native command under the same lock as publication and Backup.
    # Refuse a pending render even when its secret bytes are unchanged.
    with ownership(), time_limit(NEXTCLOUD_SECONDS):
        require(not publication_pending() and not (STATE / 'ready.json').exists(), 'nextcloud_publication_pending')
        active = read(STATE / 'active.json', {})
        require(COMMIT.fullmatch(revision) and active.get('format') == FORMAT
                and active.get('revision') == revision, 'nextcloud_active_revision_mismatch')
        source = STATE / 'current'
        protected(source, 0o700, directory=True)
        desired = read(source / AUTHENTIK_DESIRED)
        app = desired['applications']['nextcloud']
        provider = desired['oauthProviders']['nextcloud']
        require(re.fullmatch(r'[A-Za-z0-9_-]+', slug) and
                (app['provider_type'], app['provider_id'], app['slug'], provider['issuer_mode'], provider['client_id'])
                == ('oauth2', 'nextcloud', slug, 'per_provider', client_id), 'nextcloud_active_identity_mismatch')
        discovery = f'https://auth.diloreto.com/application/o/{slug}/.well-known/openid-configuration'
        native = nextcloud_command(args, client_id, discovery)
        host = live_file(NEXTCLOUD_SECRET)
        require(NEXTCLOUD_SECRET in active['files'] and host.is_file() and host.lstat().st_size >= 32,
                'nextcloud_publication_secret_missing')
        mode, group = active['files'][NEXTCLOUD_SECRET]
        protected(host, mode, group=group)
        web = [item for item in observe(source) if item[1] == 'nextcloud']
        require(len(web) == 1 and web[0][2] == str(source) and web[0][5]
                and bind_matches(web[0], host, NEXTCLOUD_MOUNT), 'nextcloud_publication_mount_mismatch')
        timeout = command_timeout(NEXTCLOUD_SECONDS)
        if not native:
            return 0
        return subprocess.run([*DOCKER, 'exec', '-u', 'www-data', web[0][0], *native],
                              env=ENV, stdin=subprocess.DEVNULL, timeout=timeout, check=False).returncode


def dispatch(cwd, args, check_connected):
    # Periphery 2.3.4: legacy_compose_cli selects the executable for both ComposeUp
    # and unwrapped ComposeExecution. The stack's explicit file and project are fixed.
    if args == ['ls', '--all', '--format', 'json']:
        # The pinned Periphery has its own five-second project listing timeout.
        listing = json.loads(docker('compose', *args, timeout=3))
        allowed_paths = {str(root / 'docker-compose.yml') for root in (PREDECESSOR, STATE / 'current')}
        allowed_paths.add(str(STATE / 'generation.json'))
        result = []
        for item in listing:
            if item['Name'] == PROJECT:
                paths = item['ConfigFiles'].split(',')
                require(all(path in allowed_paths for path in paths) and re.fullmatch(r'[a-zA-Z0-9(), ]+', item['Status']),
                        'unexpected_compose_project_listing')
                result.append({'Name': PROJECT, 'Status': item['Status'], 'ConfigFiles': ','.join(paths)})
        return json.dumps(result).encode()
    require(args[:2] == ['-p', PROJECT], 'unsupported_compose_project')
    if args[2:] == ['restart'] and Path(cwd) in (Path('/app'), Path('/')):
        return restart(check_connected)
    require(Path(cwd) == CHECKOUT and args[2:4] == ['-f', 'docker-compose.yml'], 'unsupported_compose_source')
    invocation = tuple(args[4:])
    allowed = {('config',): 'config', ('pull',): 'pull', ('up', '-d', '--remove-orphans'): 'up'}
    require(invocation in allowed, 'unsupported_compose_action')
    return deploy(allowed[invocation], check_connected)


def response(status, payload):
    stream = sys.stdout.buffer
    stream.write(f'HTTP/1.0 {status}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'.encode() + payload)
    stream.flush()


def require_connected(stream):
    with socket.socket(fileno=os.dup(stream.fileno())) as peer:
        try:
            pending = peer.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
    require(pending, 'publication_client_disconnected')
    raise Refused('invalid_request')


def request(stream):
    require(stream.readline(4096) == b'POST /compose HTTP/1.0\r\n', 'invalid_request')
    length = None
    remaining = 4096
    while remaining > 0:
        line = stream.readline(remaining)
        require(line.endswith(b'\r\n'), 'invalid_request')
        remaining -= len(line)
        if line == b'\r\n':
            break
        header, value = line.rstrip(b'\r\n').split(b':', 1)
        require(header.lower() != b'transfer-encoding', 'invalid_request')
        if header.lower() == b'content-length':
            require(length is None and re.fullmatch(rb'[0-9]{1,4}', value.strip()), 'invalid_request')
            length = int(value)
    require(remaining > 0 and length is not None and 0 < length <= 4096, 'invalid_request')
    body = stream.read(length)
    require(len(body) == length and body.endswith(b'\0'), 'invalid_request')
    cwd, *args = body[:-1].decode().split('\0')
    return dispatch(cwd, args, lambda: require_connected(stream))


def serve(stream):
    with time_limit(REQUEST_SECONDS):
        return request(stream)


def main():
    os.umask(0o077)
    args = sys.argv[1:]
    try:
        if args == ['serve']:
            response('200 OK', serve(sys.stdin.buffer))
        elif len(args) == 2 and args[0] == 'validate-manifest':
            directory = slot(args[1])
            protected(directory, 0o700, directory=True)
            protected(directory / 'manifest.json', 0o600)
            manifest((directory / 'manifest.json').read_bytes())
        elif len(args) == 3 and args[0] == 'stage':
            record_render(args[1], args[2])
        elif len(args) >= 4 and args[0] == 'nextcloud-oidc':
            return nextcloud_oidc(*args[1:4], args[4:])
        elif len(args) == 2 and args[0] == 'authorize-resume':
            with ownership():
                journal = STATE / 'journal'
                transaction = read(journal / 'transaction.json', {})
                require(not committed_journal(read(STATE / 'active.json', {}), transaction), 'publication_finalization_pending')
                require(transaction.get('revision') == args[1], 'resume_source_mismatch')
                put(journal / 'resume.json', args[1])
        else:
            raise Refused('unsupported_publication_command')
    except (Refused, InputRefusal, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            subprocess.SubprocessError, yaml.YAMLError) as exc:
        reason = str(exc) if isinstance(exc, (Refused, InputRefusal)) else (
            'publication_command_timeout' if isinstance(exc, subprocess.TimeoutExpired) else 'publication_input_or_command_failed')
        if args == ['serve']:
            try:
                response('409 Conflict', ('Managed publication refused: ' + reason + '\n').encode())
            except BrokenPipeError:
                pass
        else:
            print('Managed publication refused: ' + reason, file=sys.stderr)
        # Ansible treats ordinary native probe failures as absence, never a guard refusal.
        return 125 if args[:1] == ['nextcloud-oidc'] else 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
