#!/usr/bin/env python3
"""Exercise deployment ownership and lifecycles on disposable Linux only.

Real Ansible roles and real root-owned locks run against private paths. External
host/application operations are replaced at their existing role/module seams.
Never run on a managed host.
"""
from __future__ import annotations

import configparser
import fcntl
import json
import os
from pathlib import Path
import platform
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler

import yaml

ROOT = Path(__file__).resolve().parent.parent
DISPOSABLE = (platform.system() == "Linux" and os.geteuid() == 0
              and os.environ.get("HOME_LAB_LOCK_TEST_DISPOSABLE") == "true")
STARTED = "2000-01-01T00:00:00Z"


def role(name, entry="main", *, static=False, **variables):
    return {
        "name": f"Exercise {name} {entry}",
        f"ansible.builtin.{'import' if static else 'include'}_role": {
            "name": name, "tasks_from": entry,
        },
        "vars": variables,
    }


def assertion(*conditions):
    return {"name": "Verify observable behavior", "ansible.builtin.assert": {"that": list(conditions)}}


@unittest.skipUnless(DISPOSABLE, "requires explicitly disposable root Linux execution")
class DeploymentInterfaces(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="deployment-interfaces-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.installed = self.work / "installed"
        self.roles = self.installed / "ansible/roles"
        self.playbook = self.installed / "ansible/playbooks/fixture.yml"
        self.lock = self.work / "apply.lock"
        self.host_lock = self.work / "host.lock"
        for name in ("apply_lock", "compose_native"):
            shutil.copytree(ROOT / "ansible/roles" / name, self.roles / name)
        for name in ("observe", "credentials", "runtime-paths", "stage-source"):
            self.put(self.roles / f"compose_native/tasks/{name}.yml", [])
        publication = self.roles / "compose_native/tasks/publish.yml"
        tasks = yaml.safe_load(publication.read_text())
        for task in tasks:
            directory = task.get("ansible.builtin.file", {})
            if directory.get("path") == "/srv/home-lab-state/cli-proxy-api/auths":
                directory["path"] = str(self.work / "synthetic-auths")
        self.put(publication, tasks)
        self.put(self.roles / "compose_native/tasks/deploy.yml", [
            {"name": "Simulate a refused application mutation", "ansible.builtin.fail": {
                "msg": "synthetic mutation refusal"}, "when": "fixture_fail_mutation | default(false)"},
            {"name": "Record admitted mutation", "ansible.builtin.copy": {
                "dest": str(self.work / "mutated"), "content": "synthetic", "mode": "0600"}},
        ])
        self.put(self.roles / "borgmatic_backup/tasks/observe.yml", [
            {"name": "Record admission class", "ansible.builtin.copy": {
                "dest": str(self.work / "admission.json"), "mode": "0600",
                "content": "{{ {'admission': borgmatic_backup_observe_admission, 'lock_exists': true} | to_json }}",
            }},
            {"name": "Simulate backup-policy refusal", "ansible.builtin.fail": {
                "msg": "synthetic backup refusal"}, "when": "fixture_refuse_backup | default(false)"},
        ])
        self.put(self.roles / "borgmatic_backup/tasks/fresh.yml", [
            {"name": "Count fixture captures", "ansible.builtin.shell": "echo captured >> {{ fixture_capture_count | quote }}"},
            {"name": "Simulate local capture failure", "ansible.builtin.fail": {
                "msg": "synthetic local capture failure"}, "when": "fixture_fail_capture | default(false)"},
        ])
        self.variables = {
            "fixture_capture_count": str(self.work / "capture-count"),
            "ansible_connection": "local", "ansible_become": False,
            "ansible_python_interpreter": sys.executable, "ansible_user": "ansible-deploy",
            "ansible_facts": {"date_time": {"iso8601": STARTED}},
            "apply_lock_path": str(self.lock), "apply_lock_host_lock_path": str(self.host_lock),
            "compose_native_apply_lock_path": str(self.lock), "compose_native_apply_confirmed": True,
        }

    def put(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(value, sort_keys=False, explicit_start=True))

    def run_tasks(self, tasks, *, check=False, variables=None, playbook=None):
        if playbook is None:
            self.put(self.playbook, [{"name": "Exercise deployment interfaces", "hosts": "docker-host",
                                      "gather_facts": False, "vars": self.variables | (variables or {}),
                                      "tasks": tasks}])
            playbook = self.playbook
        environment = os.environ.copy()
        environment.update({
            "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"),
            "ANSIBLE_ROLES_PATH": str(self.roles),
            "ANSIBLE_COLLECTIONS_PATH": str(self.work / "collections"),
            "ANSIBLE_LOCAL_TEMP": str(self.work / "ansible-tmp"),
            "ANSIBLE_REMOTE_TEMP": str(self.work / "remote-tmp"),
            "TMPDIR": str(self.work), "PYTHONDONTWRITEBYTECODE": "1",
        })
        return subprocess.run(
            ["ansible-playbook", "-i", "docker-host,", "-c", "local", str(playbook),
             *(["--check"] if check else [])],
            env=environment, capture_output=True, text=True, timeout=90, check=False,
        )

    def success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def acquire(self, *, static=False, operation="fixture"):
        return role("apply_lock", static=static, apply_lock_action="acquire", apply_lock_operation=operation)

    def release(self, operation="fixture"):
        return role("apply_lock", apply_lock_action="release", apply_lock_operation=operation)

    def test_single_file_apply_lock_lifecycle_and_contention(self):
        # Check mode never creates the lock file.
        self.success(self.run_tasks([self.acquire(), assertion("not apply_lock_acquired")], check=True))
        self.assertFalse(self.lock.exists())

        # Active host flock blocks acquisition without creating the apply lock.
        self.host_lock.touch(mode=0o600)
        with self.host_lock.open("r+") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            blocked = self.run_tasks([self.acquire()])
            fcntl.flock(handle, fcntl.LOCK_UN)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertFalse(self.lock.exists())

        # Acquire provisions host.lock as 0600 root:root and writes one root-owned 0600 apply lock;
        # duplicate acquire and unacquired release refuse.
        self.host_lock.unlink()
        self.success(self.run_tasks([self.acquire(), assertion("apply_lock_acquired", f"apply_lock_started == '{STARTED}'")]))
        self.assertTrue(self.host_lock.is_file())
        self.assertEqual(self.host_lock.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.lock.is_file())
        self.assertEqual(self.lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.lock.read_text(), f"controller=ansible-deploy\noperation=fixture\nstarted={STARTED}\n")
        self.assertNotEqual(self.run_tasks([self.acquire()]).returncode, 0)
        self.assertNotEqual(self.run_tasks([self.release()]).returncode, 0)
        self.assertTrue(self.lock.is_file())
        self.lock.unlink()

        # Acquire + release in the same play verifies the exact started timestamp and unlinks atomically.
        self.success(self.run_tasks([
            self.acquire(),
            assertion("apply_lock_acquired"),
            self.release(),
            assertion("not apply_lock_acquired", "apply_lock_started == ''"),
        ]))
        self.assertFalse(self.lock.exists())

        # Release refuses if the lock file's started timestamp was altered after acquisition.
        tampered = self.run_tasks([
            self.acquire(),
            {"name": "Alter lock started timestamp", "ansible.builtin.copy": {
                "dest": str(self.lock),
                "content": "controller=ansible-deploy\noperation=fixture\nstarted=2099-01-01T00:00:00Z\n",
                "mode": "0600",
            }},
            self.release(),
        ])
        self.assertNotEqual(tampered.returncode, 0)
        self.assertTrue(self.lock.is_file())
        self.lock.unlink()

        # Failed lock clearance removes only the exact inspected file when confirmed.
        self.success(self.run_tasks([self.acquire(operation="failed-op")], variables={"ansible_user": "root"}))
        clear_vars = self.variables | {
            "iac_failed_lock_expected_operation": "failed-op",
            "iac_failed_lock_expected_controller": "root",
            "iac_lock_clear_confirmed": True,
        }
        wrong_op = subprocess.run(
            ["ansible-playbook", "-i", "docker-host,", "-c", "local",
             str(ROOT / "ansible/playbooks/clear-failed-apply-lock.yml"),
             "-e", json.dumps(clear_vars | {"iac_failed_lock_expected_operation": "other-op"})],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(wrong_op.returncode, 0)
        self.assertTrue(self.lock.is_file())
        cleared = subprocess.run(
            ["ansible-playbook", "-i", "docker-host,", "-c", "local",
             str(ROOT / "ansible/playbooks/clear-failed-apply-lock.yml"),
             "-e", json.dumps(clear_vars)],
            capture_output=True, text=True, check=False,
        )
        self.success(cleared)
        self.assertFalse(self.lock.exists())

        # Proxmox failed lock clearance works via iac_failed_lock_host=proxmox.
        self.success(self.run_tasks([self.acquire(operation="sata-power-policy-convergence")]))
        proxmox_clear_vars = {k: v for k, v in self.variables.items() if k != "compose_native_apply_lock_path"} | {
            "iac_failed_lock_host": "proxmox",
            "iac_failed_lock_expected_operation": "sata-power-policy-convergence",
            "iac_failed_lock_expected_controller": "ansible-deploy",
            "iac_lock_clear_confirmed": True,
        }
        cleared_proxmox = subprocess.run(
            ["ansible-playbook", "-i", "proxmox,", "-c", "local",
             str(ROOT / "ansible/playbooks/clear-failed-apply-lock.yml"),
             "-e", json.dumps(proxmox_clear_vars)],
            capture_output=True, text=True, check=False,
        )
        self.success(cleared_proxmox)
        self.assertFalse(self.lock.exists())

        # Symlinked host.lock must be refused before acquisition.
        self.host_lock.unlink(missing_ok=True)
        real_target = self.work / "real-target"
        real_target.write_text("", encoding="utf-8")
        real_target.chmod(0o600)
        self.host_lock.symlink_to(real_target)
        symlink_acquire = self.run_tasks([self.acquire()])
        self.assertNotEqual(symlink_acquire.returncode, 0)
        self.assertFalse(self.lock.exists())
        self.host_lock.unlink()

    def test_shared_apply_releases_on_success_and_retains_lock_on_failure(self):
        for controller, automated in (("ansible-deploy", False), ("root", True)):
            with self.subTest(controller=controller):
                self.success(self.run_tasks([
                    role("compose_native", "apply", compose_native_automated=automated,
                         compose_native_change_class="routine" if automated else "data"),
                    assertion("not apply_lock_acquired"),
                ], variables={"ansible_user": controller}))
                self.assertFalse(self.lock.exists())
                self.assertTrue((self.work / "mutated").exists())
                (self.work / "mutated").unlink()

        for failure in ("fixture_fail_capture", "fixture_refuse_backup", "fixture_fail_mutation"):
            with self.subTest(failure=failure):
                result = self.run_tasks([role("compose_native", "apply")], variables={failure: True})
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.lock.is_file())
                self.assertFalse((self.work / "mutated").exists())
                self.lock.unlink()

    def test_transaction_flushes_notified_handlers_before_releasing_ownership(self):
        self.put(self.roles / "handler_fixture/tasks/main.yml", [{
            "name": "Mutate and notify a handler inside the transaction",
            "ansible.builtin.command": {"argv": [sys.executable, "-c", "pass"]},
            "changed_when": True,
            "notify": "Record handler under ownership",
        }])
        self.put(self.roles / "handler_fixture/handlers/main.yml", [{
            "name": "Record handler under ownership",
            "ansible.builtin.copy": {
                "src": str(self.lock),
                "dest": str(self.work / "handler-lock"),
                "remote_src": True,
                "mode": "0600",
            },
        }])
        self.success(self.run_tasks([role(
            "compose_native",
            "transaction",
            compose_native_apply_operation="handler-fixture",
            compose_native_change_class="data",
            compose_native_transaction_role="handler_fixture",
        )]))
        self.assertTrue((self.work / "handler-lock").is_file())
        self.assertFalse(self.lock.exists())

    def test_docker_maintenance_unit_uses_native_flock_and_condition(self):
        unit_path = self.work / "home-lab-docker-image-prune.service"
        tasks = yaml.safe_load((ROOT / "ansible/roles/docker_maintenance/tasks/main.yml").read_text())
        render_task = next(task for task in tasks if task.get("name") == "Install native Docker image-prune service")
        render_task = dict(render_task)
        render_task["ansible.builtin.copy"] = dict(render_task["ansible.builtin.copy"])
        render_task["ansible.builtin.copy"]["dest"] = str(unit_path)
        self.success(self.run_tasks([render_task], variables={
            "docker_maintenance_apply_lock_path": str(self.lock),
            "docker_maintenance_host_lock_path": str(self.host_lock),
        }))
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(unit_path.read_text())
        self.assertEqual(parser["Unit"]["ConditionPathExists"], f"!{self.lock}")
        exec_start = parser["Service"]["ExecStart"]
        self.assertIn(f"/usr/bin/flock --exclusive --nonblock --conflict-exit-code 0 {self.host_lock}", exec_start)
        self.assertIn('test ! -e "$1" && test ! -L "$1"', exec_start)
        self.assertIn(str(self.lock), exec_start)

        # Verify flock defers with exit 0 when the host lock is held.
        marker = self.work / "prune-ran"
        self.host_lock.touch(mode=0o600)
        with self.host_lock.open("r+") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            deferred = subprocess.run(
                ["/usr/bin/flock", "--exclusive", "--nonblock", "--conflict-exit-code", "0",
                 str(self.host_lock), "/usr/bin/touch", str(marker)],
                capture_output=True, text=True, check=False,
            )
            fcntl.flock(handle, fcntl.LOCK_UN)
        self.assertEqual(deferred.returncode, 0, deferred.stderr)
        self.assertFalse(marker.exists())

    def radio_fixture(self, *, running=True, fail_start=False, tamper_start=False):
        store = self.work / "radio-store"
        if store.exists():
            shutil.rmtree(store)
        store.mkdir(mode=0o755)
        os.chown(store, 1000, 1000)
        settings = store / "settings.json"
        value = {"backup": {"storeBackup": False, "nvmBackup": False, "unmanaged": "preserved"},
                 "zwave": {"securityKey": "synthetic-private-radio-key"}, "other": {"preserve": True}}
        settings.write_text(json.dumps(value))
        settings.chmod(0o644)
        os.chown(settings, 1000, 1000)
        before = self.work / "radio-before.json"
        before.unlink(missing_ok=True)
        state = self.work / "radio-running"
        state.write_text(str(running).lower())
        events = self.work / "radio-events"
        events.unlink(missing_ok=True)
        shim = self.work / "radio-docker.py"
        shim.write_text(f"""import pathlib, sys
state = pathlib.Path({str(state)!r})
events = pathlib.Path({str(events)!r})
command = sys.argv[1]
if command == 'inspect':
    print(state.read_text())
elif command in ('stop', 'start'):
    assert pathlib.Path({str(self.lock)!r}).is_file()
    with events.open('a') as output:
        output.write(command + '\\n')
    if command == 'start' and {fail_start!r}:
        sys.exit(1)
    if command == 'start' and {tamper_start!r}:
        import json
        settings = pathlib.Path({str(settings)!r})
        value = json.loads(settings.read_text())
        value['other']['preserve'] = False
        settings.write_text(json.dumps(value))
    state.write_text('true' if command == 'start' else 'false')
else:
    sys.exit(2)
""")
        server = socketserver.TCPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        self.addCleanup(server.server_close)
        plays = yaml.safe_load((ROOT / "ansible/playbooks/configure-radio-backups.yml").read_text())

        def fixture(val):
            if isinstance(val, str):
                return val.replace("/srv/home-lab-state/zwave-data", str(store)).replace(
                    "/var/lib/borgmatic/radio-settings-before.json", str(before))
            if isinstance(val, list):
                return [fixture(item) for item in val]
            if isinstance(val, dict):
                result = {key: fixture(item) for key, item in val.items()}
                command = result.get("ansible.builtin.command", {})
                if command.get("argv", [])[:1] == ["docker"]:
                    command["argv"] = [sys.executable, str(shim), *command["argv"][1:]]
                if "ansible.builtin.wait_for" in result:
                    result["ansible.builtin.wait_for"].update(port=server.server_address[1], timeout=2)
                return result
            return val

        plays = fixture(plays)
        plays[0]["vars"].update({key: val for key, val in self.variables.items() if key != "ansible_facts"})
        plays[0]["vars"]["radio_backups_apply_confirmed"] = True
        self.put(self.playbook, plays)
        return store, settings, before, state, events, value

    def test_radio_permissions_schedule_readback_and_idempotence(self):
        store, settings, before, state, events, original = self.radio_fixture()
        raw = settings.read_bytes()
        self.success(self.run_tasks([], check=True, playbook=self.playbook))
        self.assertEqual(settings.read_bytes(), raw)
        self.assertFalse(events.exists())
        self.assertFalse(self.lock.exists())
        result = self.run_tasks([], playbook=self.playbook)
        self.success(result)
        self.assertNotIn("synthetic-private-radio-key", result.stdout + result.stderr)
        updated = json.loads(settings.read_text())
        self.assertEqual(updated["zwave"], original["zwave"])
        self.assertEqual(updated["other"], original["other"])
        self.assertEqual(updated["backup"]["unmanaged"], "preserved")
        self.assertTrue(updated["backup"]["nvmBackup"] and updated["backup"]["storeBackup"])
        self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
        self.assertEqual(store.stat().st_mode & 0o777, 0o700)
        self.assertEqual(events.read_text().splitlines(), ["stop", "start"])
        self.assertFalse(before.exists())
        self.assertFalse(self.lock.exists())

    def test_radio_failures_retain_before_image_and_lock(self):
        for kwargs in ({"tamper_start": True}, {"fail_start": True}):
            with self.subTest(**kwargs):
                _, settings, before, _, _, _ = self.radio_fixture(**kwargs)
                raw = settings.read_bytes()
                self.assertNotEqual(self.run_tasks([], playbook=self.playbook).returncode, 0)
                self.assertEqual(before.read_bytes(), raw)
                self.assertTrue(self.lock.is_file())
                self.lock.unlink()
                before.unlink()

    def test_radio_preserves_stopped_service_and_refuses_unresolved_before_image(self):
        _, settings, before, state, events, _ = self.radio_fixture(running=False)
        self.success(self.run_tasks([], playbook=self.playbook))
        self.assertFalse(events.exists())
        self.assertEqual(state.read_text(), "false")
        self.assertFalse(self.lock.exists())

        _, _, before, _, events, _ = self.radio_fixture()
        before.write_bytes(b"protected-unresolved-before-image")
        before.chmod(0o600)
        self.assertNotEqual(self.run_tasks([], playbook=self.playbook).returncode, 0)
        self.assertFalse(events.exists())
        self.assertEqual(before.read_bytes(), b"protected-unresolved-before-image")

    def install_docker_adapter(self):
        """Replace external Docker calls, recording targets and controllable failures."""
        collection = self.work / "collections/ansible_collections/community/docker/plugins"
        action = '''from pathlib import Path
import json
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        arguments = self._task.args
        kind = self._task.action.rsplit('.', 1)[-1]
        work = Path(variables['fixture_work'])
        event = {'kind': kind, 'firewall_exists': (work / 'firewall').exists(), **arguments}
        with (work / 'docker-events.jsonl').open('a') as output:
            output.write(json.dumps(event) + '\\n')
        if kind == 'docker_container_info':
            return {'changed': False, 'exists': True, 'container': {
                'State': {'Running': True}, 'HostConfig': {'NetworkMode': 'host'},
                'Config': {'Env': []}, 'Mounts': [
                    {'Destination': '/etc/wolf', 'Source': '/mnt/games/wolf'},
                    {'Destination': '/run/user/wolf', 'Source': str(work)},
                ],
            }}
        failure = variables.get('fixture_docker_failure', '')
        state = arguments.get('state')
        wolf = arguments.get('services') == ['wolf']
        if wolf and state == 'stopped' and failure == 'concurrent':
            path = Path(variables['wolf_security_config_path'])
            path.write_text(path.read_text() + '# concurrent edit\\n')
        if wolf and state == 'present':
            if failure == 'startup-rewrite':
                path = Path(variables['wolf_security_config_path'])
                path.write_text(path.read_text() + '# startup rewrite\\n')
            if failure == 'restart':
                return {'failed': True, 'msg': 'synthetic restart failure'}
        if failure == 'recreate' and arguments.get('recreate') == 'always':
            return {'failed': True, 'msg': 'synthetic recreation failure'}
        return {'changed': False, 'containers': [{'Name': 'fixture'}]}
'''
        for name in ("docker_compose_v2", "docker_compose_v2_pull", "docker_container_info"):
            (collection / "action").mkdir(parents=True, exist_ok=True)
            (collection / "action" / f"{name}.py").write_text(action)
            (collection / "modules").mkdir(exist_ok=True)
            (collection / "modules" / f"{name}.py").write_text("# Fixture action executes controller-side.\n")
        self.variables["fixture_work"] = str(self.work)

    def docker_events(self):
        path = self.work / "docker-events.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def prepare_source_readers(self):
        """Keep real defaults; substitute application I/O, not source routing."""
        self.selected = self.work / "selected"
        for tree, label in ((self.installed, "installed"), (self.selected, "selected")):
            (tree / "secrets").mkdir(parents=True)
            for name in ("production", "download-clients"):
                (tree / f"secrets/{name}.sops.yaml").write_text(label)
            (tree / "services/data/wolf").mkdir(parents=True)
            (tree / "services/data/wolf/security.json").write_text(json.dumps({"source": label}))
            (tree / "scripts").mkdir()
            (tree / "scripts/check-qbittorrent-password.py").write_text(f"print('{label}')\n")
        (self.installed / "scripts/compose-mounts.py").write_text("print('{}')\n")
        (self.selected / "scripts/compose-mounts.py").write_text("raise RuntimeError('candidate code executed')\n")
        self.put(self.selected / "ansible/roles/shelfmark/tasks/main.yml", [
            {"ansible.builtin.fail": {"msg": "candidate role executed"}},
        ])
        for name in ("shelfmark", "wolf_security"):
            destination = self.roles / name / "defaults/main.yml"
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "ansible/roles" / name / "defaults/main.yml", destination)
        self.put(self.roles / "shelfmark/tasks/main.yml", [
            {"name": "Read through the installed helper", "ansible.builtin.command": {"argv": [
                sys.executable, "{{ shelfmark_implementation_root }}/scripts/check-qbittorrent-password.py",
            ]}, "register": "fixture_helper", "changed_when": False},
            {"name": "Expose only synthetic reader outcomes", "ansible.builtin.copy": {
                "dest": str(self.work / "shelfmark.json"), "mode": "0600", "content":
                "{{ {'source': lookup('ansible.builtin.file', shelfmark_production_sops_file), "
                "'clients': lookup('ansible.builtin.file', shelfmark_download_clients_sops_file), "
                "'implementation': fixture_helper.stdout} | to_json }}",
            }},
        ])
        self.put(self.roles / "wolf_security/tasks/images.yml", [
            {"ansible.builtin.copy": {"dest": str(self.work / "wolf.json"), "mode": "0600",
                                      "content": "{{ wolf_security_policy | to_json }}"}},
        ])
        self.install_docker_adapter()
        (self.work / "candidate.tar").write_text("synthetic archive")
        self.variables.update({
            "compose_native_source_changed": False, "compose_native_automated": True,
            "compose_native_expected_service_count": 1,
            "compose_native_current_dir": str(self.selected),
            "compose_native_runtime_cli": [sys.executable, "-c", "print('fixture')"],
            "compose_native_source_archives": {"results": [{}, {"stat": {"checksum": "a" * 64}}]},
            "compose_native_artifact_identity_path": str(self.work / "artifact"),
            "compose_native_source_candidate_path": str(self.work / "candidate.tar"),
            "compose_native_source_archive_path": str(self.work / "accepted.tar"),
        })

    def test_compose_routes_selected_data_but_not_selected_code(self):
        self.prepare_source_readers()
        self.success(self.run_tasks([role("compose_native", "converge",
                                          compose_native_controller_root=str(self.selected))]))
        self.assertEqual(json.loads((self.work / "shelfmark.json").read_text()), {
            "source": "selected", "clients": "selected", "implementation": "installed",
        })
        self.assertEqual(json.loads((self.work / "wolf.json").read_text()), {"source": "selected"})
        self.assertTrue((self.work / "accepted.tar").exists())

    def test_scheduled_composition_routes_source_and_cleans_scratch_on_failure(self):
        self.prepare_source_readers()
        self.put(self.roles / "compose_schedule/tasks/select.yml", [
            {"ansible.builtin.copy": {"src": str(self.selected) + "/",
                                      "dest": "{{ compose_schedule_workspace.path }}/source/", "mode": "preserve"}},
        ])
        self.put(self.roles / "compose_native/tasks/deploy.yml", [
            {"ansible.builtin.fail": {"msg": "synthetic mutation refusal"},
             "when": "fixture_fail_mutation | default(false)"},
            {"ansible.builtin.include_tasks": "converge.yml"},
        ])
        playbook = self.playbook.parent / "deploy-compose-automatic.yml"
        for fail in (False, True):
            with self.subTest(fail=fail):
                plays = yaml.safe_load((ROOT / "ansible/playbooks/deploy-compose-automatic.yml").read_text())
                plays[0]["gather_facts"] = False
                plays[0].setdefault("vars", {}).update(self.variables | {
                    "ansible_user": "root", "fixture_fail_mutation": fail,
                })
                self.put(playbook, plays)
                result = self.run_tasks([], playbook=playbook)
                if fail:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(self.lock.is_file())
                else:
                    self.success(result)
                    self.assertFalse(self.lock.exists())
                    self.assertEqual(json.loads((self.work / "shelfmark.json").read_text()), {
                        "source": "selected", "clients": "selected", "implementation": "installed",
                    })
                    self.assertEqual(json.loads((self.work / "wolf.json").read_text()), {"source": "selected"})
                self.assertEqual(list(self.work.glob("home-lab-compose-*")), [])

    def test_standalone_reader_retains_independent_source_selection(self):
        self.prepare_source_readers()
        self.success(self.run_tasks([role("shelfmark", shelfmark_controller_root=str(self.selected))]))
        self.assertEqual(json.loads((self.work / "shelfmark.json").read_text()), {
            "source": "selected", "clients": "selected", "implementation": "installed",
        })

    def prepare_publication(self, *, changed=False):
        """Real publication and mount observation; only Docker/secret authority vary."""
        self.prepare_source_readers()
        for name in ("app", "stable", "removed"):
            (self.selected / name).write_text("original")
        credentials = self.work / "credentials"
        credentials.mkdir()
        (credentials / "secret").write_text("synthetic-original")
        (credentials / "secret").chmod(0o600)
        incoming = self.work / "incoming"
        shutil.copytree(self.selected, incoming)
        (incoming / "model-image").write_text("synthetic image-only change")
        if changed:
            (incoming / "app").write_text("replacement")
            (incoming / "removed").unlink()
        mounts = {
            name: [{"Type": "bind", "Source": str(path), "RW": False}]
            for name, path in {
                "app": self.selected / "app", "stable": self.selected / "stable",
                "removed": self.selected / "removed", "secret-app": credentials / "secret",
            }.items()
        }
        projection = "\n".join(json.dumps(value) + " " + name for name, value in mounts.items())
        (self.installed / "scripts/compose-mounts.py").write_text(
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('mounts', {str(ROOT / 'scripts/compose-mounts.py')!r})\n"
            "module = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(module)\n"
            f"module.run = lambda args: 'synthetic-id' if args[1] == 'ps' else {projection!r}\n"
            f"sys.argv[sys.argv.index('--credentials-root') + 1] = {str(credentials)!r}\n"
            "module.main()\n"
        )
        self.put(self.roles / "compose_native/tasks/credentials.yml", [
            {"name": "Publish a synthetic credential through native atomic copy", "ansible.builtin.copy": {
                "dest": str(credentials / "secret"), "mode": "0600",
                "content": "synthetic-replacement" if changed else "synthetic-original",
            }},
        ])
        self.variables.update({
            "compose_native_source_changed": True,
            "compose_native_incoming_source": {"path": str(incoming)},
            "compose_native_previous_dir": str(self.work / "previous"),
            "compose_native_runtime_cli": [sys.executable, "-c", "print('app\\nsecret-app\\nstable')"],
        })
        (self.work / "accepted.tar").write_text("previous accepted source")
        (self.work / "artifact").write_text("previous artifact")

    def publication(self):
        return [self.acquire(), role("compose_native", "converge",
                                     compose_native_controller_root=str(self.selected)), self.release()]

    def test_publication_keeps_unchanged_mount_consumers_running(self):
        self.prepare_publication()
        self.success(self.run_tasks(self.publication()))
        events = self.docker_events()
        self.assertEqual([event.get("recreate") for event in events], ["auto"])
        self.assertTrue(events[0]["remove_orphans"])
        self.assertEqual((self.work / "accepted.tar").read_text(), "synthetic archive")
        self.assertFalse((self.work / "previous").exists())
        self.assertFalse(self.lock.exists())

    def test_publication_recreates_only_changed_surviving_consumers(self):
        self.prepare_publication(changed=True)
        self.success(self.run_tasks(self.publication()))
        targeted, complete = self.docker_events()
        self.assertEqual(targeted["services"], ["app", "secret-app"])
        self.assertEqual(targeted["recreate"], "always")
        self.assertFalse(targeted["dependencies"])
        self.assertFalse(targeted["remove_orphans"])
        self.assertEqual(complete["recreate"], "auto")
        self.assertEqual((self.selected / "app").read_text(), "replacement")
        self.assertEqual((self.work / "credentials/secret").read_text(), "synthetic-replacement")
        self.assertEqual((self.work / "accepted.tar").read_text(), "synthetic archive")
        self.assertFalse(self.lock.exists())

    def assert_publication_retained(self):
        self.assertEqual((self.work / "accepted.tar").read_text(), "previous accepted source")
        self.assertEqual((self.work / "artifact").read_text(), "previous artifact")
        self.assertTrue((self.work / "candidate.tar").is_file())
        self.assertEqual((self.work / "previous/app").read_text(), "original")
        self.assertTrue(self.lock.is_file())

    def test_failed_recreation_retains_lock_before_image_and_accepted_source(self):
        self.prepare_publication(changed=True)
        result = self.run_tasks(self.publication(), variables={"fixture_docker_failure": "recreate"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([event.get("recreate") for event in self.docker_events()], ["always"])
        self.assert_publication_retained()

    def test_failed_final_verification_does_not_accept_published_source(self):
        self.prepare_publication(changed=True)
        self.put(self.roles / "compose_native/tasks/observe.yml", [
            {"ansible.builtin.fail": {"msg": "synthetic health refusal"}},
        ])
        result = self.run_tasks(self.publication())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("synthetic health refusal", result.stdout)
        self.assertEqual([event.get("recreate") for event in self.docker_events()], ["always", "auto"])
        self.assert_publication_retained()

    def prepare_wolf(self, *, current=False, active=False):
        shutil.copytree(ROOT / "ansible/roles/wolf_security", self.roles / "wolf_security", dirs_exist_ok=True)
        (self.work / "docker-events.jsonl").unlink(missing_ok=True)
        (self.work / "firewall").unlink(missing_ok=True)
        (self.work / "wolf.sock").unlink(missing_ok=True)
        self.install_docker_adapter()
        self.wolf_config = self.work / "config.toml"
        self.wolf_original = (
            "hostname = 'synthetic'\n"
            "image = 'ghcr.io/games-on-whales/es-de:edge@sha256:" + "a" * 64 + "'\n"
            "image = 'ghcr.io/games-on-whales/steam:edge@sha256:" + ("b" if current else "c") * 64 + "'\n"
        )
        self.wolf_config.write_text(self.wolf_original)
        self.wolf_config.chmod(0o600)
        os.chown(self.wolf_config, 1000, 1000)
        policy = json.loads((ROOT / "services/data/wolf/security.json").read_text())
        policy["image_pins"] = [
            {"source": f"ghcr.io/games-on-whales/{name}:edge",
             "image": f"ghcr.io/games-on-whales/{name}:edge@sha256:" + digest * 64}
            for name, digest in (("es-de", "a"), ("steam", "b"))
        ]
        self.variables.update({
            "wolf_security_policy": policy, "wolf_security_config_path": str(self.wolf_config),
            "wolf_security_before_image_parent": str(self.work), "wolf_security_console_confirmed": True,
            "compose_native_current_dir": str(self.work), "compose_native_project_name": "synthetic",
            "compose_native_runtime_env_path": str(self.work / "unused.env"),
            "compose_native_home": str(self.work),
        })
        main = self.roles / "wolf_security/tasks/main.yml"
        main.write_text(main.read_text().replace("/mnt/games/wolf/cfg/config.toml", str(self.wolf_config)))
        self.put(self.roles / "wolf_security/tasks/firewall.yml", [
            {"name": "Record the external firewall mutation", "ansible.builtin.copy": {
                "dest": str(self.work / "firewall"), "content": "synthetic", "mode": "0600"}},
        ])

        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler):
                key = handler.path.rsplit("/", 1)[-1]
                data = [{"id": "synthetic"}] if active and key == "sessions" else []
                payload = json.dumps({"success": True, key: data}).encode()
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(payload)))
                handler.end_headers()
                handler.wfile.write(payload)

            def log_message(handler, *args):
                pass

        server = socketserver.UnixStreamServer(str(self.work / "wolf.sock"), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def wolf(self, entry="images"):
        return [self.acquire(), role("wolf_security", entry), self.release()]

    def test_wolf_changed_entry_updates_later_pin_restarts_and_is_idempotent(self):
        self.prepare_wolf()
        self.success(self.run_tasks(self.wolf()))
        self.assertEqual(self.wolf_config.read_text(), self.wolf_original.replace("c" * 64, "b" * 64))
        self.assertEqual([event.get("state", "observe") for event in self.docker_events()],
                         ["observe", "stopped", "present"])
        metadata = self.wolf_config.stat()
        self.assertEqual((metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777), (1000, 1000, 0o600))
        self.assertEqual(list(self.work.glob("home-lab-wolf-security.*")), [])
        self.assertFalse((self.work / "firewall").exists())
        before = self.docker_events()
        self.success(self.run_tasks(self.wolf()))
        self.assertEqual(self.docker_events(), before)
        self.assertFalse(self.lock.exists())

    def test_wolf_noop_avoids_even_busy_writer_observation(self):
        self.prepare_wolf(current=True, active=True)
        self.success(self.run_tasks(self.wolf()))
        self.assertEqual(self.docker_events(), [])
        self.assertEqual(self.wolf_config.read_text(), self.wolf_original)
        self.assertFalse((self.work / "firewall").exists())

    def test_wolf_changed_entry_refuses_busy_writer_before_mutation(self):
        self.prepare_wolf(active=True)
        result = self.run_tasks(self.wolf())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([event["kind"] for event in self.docker_events()], ["docker_container_info"])
        self.assertEqual(self.wolf_config.read_text(), self.wolf_original)
        self.assertTrue(self.lock.is_file())
        self.assertEqual(list(self.work.glob("home-lab-wolf-security.*")), [])

    def test_wolf_check_mode_admits_without_mutating(self):
        self.prepare_wolf()
        self.success(self.run_tasks([role("wolf_security", "images")], check=True))
        self.assertEqual([event["kind"] for event in self.docker_events()], ["docker_container_info"])
        self.assertEqual(self.wolf_config.read_text(), self.wolf_original)
        self.assertEqual(list(self.work.glob("home-lab-wolf-security.*")), [])

    def test_wolf_full_security_ordering_and_refusals(self):
        self.prepare_wolf()
        self.wolf_config.write_text(self.wolf_original + "image = 'unknown:latest'\n")
        self.assertNotEqual(self.run_tasks(self.wolf("main")).returncode, 0)
        self.assertFalse((self.work / "firewall").exists())
        self.assertTrue(self.lock.is_file())
        self.lock.unlink()

        self.prepare_wolf()
        result = self.run_tasks(self.wolf("main"), variables={"fixture_docker_failure": "restart"})
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.work / "firewall").exists())
        self.assertEqual([event["firewall_exists"] for event in self.docker_events()], [False, True, True])
        self.assertTrue(self.lock.is_file())
        self.assertEqual(len(list(self.work.glob("home-lab-wolf-security.*/config.toml"))), 1)

    def test_wolf_failures_retain_before_images_without_automatic_rollback(self):
        self.prepare_wolf()
        for failure in ("concurrent", "restart", "startup-rewrite"):
            with self.subTest(failure=failure):
                self.wolf_config.write_text(self.wolf_original)
                result = self.run_tasks(self.wolf(), variables={"fixture_docker_failure": failure})
                self.assertNotEqual(result.returncode, 0)
                before_images = list(self.work.glob("home-lab-wolf-security.*/config.toml"))
                self.assertEqual(len(before_images), 1)
                expected = self.wolf_original + ("# concurrent edit\n" if failure == "concurrent" else "")
                self.assertEqual(before_images[0].read_text(), expected)
                self.assertEqual(before_images[0].stat().st_mode & 0o777, 0o600)
                self.assertTrue(self.lock.is_file())
                shutil.rmtree(before_images[0].parent)
                self.lock.unlink()


if __name__ == "__main__":
    unittest.main()
