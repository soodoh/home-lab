#!/usr/bin/env python3
"""Qualify the LiveSync role on a disposable Linux host with local Docker and sudo."""

import base64
from contextlib import contextmanager
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import quote, quote_plus

import yaml

from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook

ROOT = Path(__file__).resolve().parents[1]
SUBNET = ipaddress.ip_network("172.29.241.0/29")
ALTERNATE_SUBNET = ipaddress.ip_network("172.29.241.8/29")
DENIAL = {"error": "forbidden", "reason": "You are not allowed to access this db."}


def password():
    return secrets.token_hex(16) + ":+/$="


class LiveSyncConvergence(unittest.TestCase):
    def setUp(self):
        self.require(sys.platform == "linux" and Path("/usr/bin/docker").is_file()
                     and Path("/var/run/docker.sock").is_socket(),
                     "LiveSync integration needs a local Linux Docker fixture with native bridge access")
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="livesync-test-")))
        self.project = "livesync-test-" + secrets.token_hex(6)
        self.network = self.project + "_fixture"
        self.admin = ("admin_" + secrets.token_hex(8), password())
        self.alice = ("member_" + secrets.token_hex(8), password())
        self.bob = ("member_" + secrets.token_hex(8), password())
        self.rotated_bob = (self.bob[0], password())
        self.cookie_secret = secrets.token_hex(32)
        self.shared, self.private = "fixture-shared+$", "fixture-private"

        docker_config = self.work / "docker"
        docker_config.mkdir()
        # An explicit anonymous config prevents Docker from discovering a credential helper.
        (docker_config / "config.json").write_text('{"auths":{"https://index.docker.io/v1/":{}}}')
        self.docker_env = {"DOCKER_CONFIG": str(docker_config), "DOCKER_HOST": "unix:///var/run/docker.sock",
                           "HOME": str(self.work), "TMPDIR": str(self.work)}
        networks = self.docker("network", "ls", "--quiet").split()
        for network in json.loads(self.docker("network", "inspect", *networks)):
            for config in network["IPAM"]["Config"] or []:
                subnet = config.get("Subnet")
                if subnet:
                    existing = ipaddress.ip_network(subnet)
                    self.require(existing.version != SUBNET.version or not any(
                        subnet.overlaps(existing) for subnet in (SUBNET, ALTERNATE_SUBNET)
                    ), "LiveSync fixture subnet overlaps an existing Docker network")
            self.require(network["Name"] not in (self.network, self.project + "_alternate", self.project + "_missing"),
                         "LiveSync fixture network name is in use")
        names = self.docker("container", "ls", "--all", "--format", "{{.Names}}").splitlines()
        volumes = self.docker("volume", "ls", "--format", "{{.Name}}").splitlines()
        self.require(self.project not in names and self.project + "-absent" not in names
                     and self.project + "_data" not in volumes,
                     "LiveSync fixture container or volume name is in use")

        credentials = self.work / "couchdb.ini"
        credentials.write_text(
            "[couchdb]\nsingle_node = true\n[cluster]\nn = 1\nq = 2\n"
            "[chttpd]\nrequire_valid_user_except_for_up = true\n"
            f"[admins]\n{self.admin[0]} = {self.admin[1]}\n"
            f"[chttpd_auth]\nsecret = {self.cookie_secret}\n"
        )
        self.command([*([] if os.geteuid() == 0 else ["sudo", "-n"]), "chgrp", "5984", str(credentials)],
                     "make the fixture INI readable by the CouchDB group")
        credentials.chmod(0o440)
        image = yaml.safe_load((ROOT / "services/livesync.yml").read_text())["services"]["livesync"]["image"]
        self.require("@sha256:" in image, "LiveSync CouchDB image is not digest-pinned")
        (self.work / "compose.yml").write_text(yaml.safe_dump({
            "services": {"couchdb": {
                "image": image,
                "container_name": self.project,
                "user": "5984:5984",
                "logging": {"driver": "none"},
                "ulimits": {"nofile": {"soft": 65536, "hard": 65536}},
                "volumes": ["data:/opt/couchdb/data",
                            f"{credentials}:/opt/couchdb/etc/local.d/20-fixture.ini:ro"],
                "networks": ["fixture"],
            }},
            "networks": {"fixture": {"driver": "bridge", "internal": True,
                                     "ipam": {"config": [{"subnet": str(SUBNET)}]}}},
            "volumes": {"data": {}},
        }))
        self.compose("config", "--quiet")
        self.addCleanup(self.compose, "down", "--volumes")
        self.compose("up", "--pull", "never", "--detach")
        container, = json.loads(self.docker("container", "inspect", self.project))
        bridge, = json.loads(self.docker("network", "inspect", self.network))
        attached = container["NetworkSettings"]["Networks"]
        self.require(list(attached) == [self.network] and bridge["Internal"] and bridge["Driver"] == "bridge"
                     and bridge["IPAM"]["Config"][0]["Subnet"] == str(SUBNET)
                     and bridge["Labels"]["com.docker.compose.project"] == self.project
                     and not container["HostConfig"]["PortBindings"],
                     "LiveSync fixture is not isolated on its expected bridge")
        address = ipaddress.ip_address(attached[self.network]["IPAddress"])
        self.require(address in SUBNET, "LiveSync fixture has an unexpected address")
        self.address = str(address)
        for _ in range(60):
            try:
                if self.get("/_up")[0] == 200:
                    break
            except (OSError, http.client.HTTPException, ValueError):
                pass
            time.sleep(1)
        else:
            self.fail("Pinned CouchDB did not become ready on the fixture bridge")

        self.age_key, self.recipient, self.sops = make_age_key(self.work)
        self.production = encrypt_sops(self.work, self.sops, self.recipient, "production", {
            "LIVESYNC_ADMIN_PASSWORD": self.admin[1],
        }, "yaml")

    def require(self, condition, message):
        # Never attach subprocess output, HTTP payloads, or compared credential-bearing values.
        if not condition:
            self.fail(message)

    def command(self, argv, action, *, env=None):
        result = subprocess.run(argv, cwd=self.work, env=env, capture_output=True, text=True, timeout=180)
        self.require(result.returncode == 0, f"Could not {action}")
        return result.stdout

    def docker(self, *args):
        return self.command(["/usr/bin/docker", *args], f"run Docker {args[0]} {args[1]}", env=self.docker_env)

    def compose(self, *args):
        return self.command(["/usr/bin/docker", "compose", "--project-name", self.project,
                             "--file", "compose.yml", *args], f"run fixture Compose {args[0]}", env=self.docker_env)

    @contextmanager
    def alternate_bridge(self, *, internal):
        name = self.project + "_alternate"
        self.docker("network", "create", "--driver", "bridge", "--subnet", str(ALTERNATE_SUBNET),
                    "--opt", "com.docker.network.bridge.enable_ip_masquerade=false",
                    *(["--internal"] if internal else []), name)
        try:
            self.docker("network", "connect", name, self.project)
            try:
                yield name
            finally:
                self.docker("network", "disconnect", name, self.project)
        finally:
            self.docker("network", "rm", name)

    def get(self, path, credentials=None):
        headers = {"Authorization": "Basic " + self.basic(credentials)} if credentials else {}
        conn = http.client.HTTPConnection(self.address, 5984, timeout=2)
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    @staticmethod
    def basic(credentials):
        return base64.b64encode(":".join(credentials).encode()).decode()

    def role(self, phase, *, rotated=False, check=False, wrong_grant=None, topology_refused=False,
             network_name=None, absent_container=False):
        bob = self.rotated_bob if rotated else self.bob
        users = [dict(username=name, password=secret) for name, secret in (self.alice, bob)]
        databases = [dict(name=self.shared, users=[self.alice[0]] + ([] if rotated else [bob[0]])),
                     dict(name=self.private, users=[bob[0]])]
        variables = {"livesync_container_name": self.project + ("-absent" if check or absent_container else ""),
                     "livesync_ingress_network_name": network_name or self.network,
                     "livesync_admin_user": self.admin[0],
                     "ansible_python_interpreter": "/usr/bin/python3",
                     "ansible_remote_tmp": str(self.work / "ansible-remote")}
        role = {"name": "livesync"}
        if wrong_grant is not None:
            # Invoke the verifier without repairing the actual vault policy first.
            role["tasks_from"] = "verify-user"
            variables.update(livesync_couchdb_url=f"http://{self.address}:5984", livesync_user=users[1],
                             livesync_databases=[wrong_grant])
        else:
            variables.update(
                sops_authority_production_file=str(self.production),
                sops_authority_livesync_file=str(encrypt_sops(self.work, self.sops, self.recipient, "livesync", {
                    "users": users, "databases": databases,
                }, "json")),
                sops_authority_age_keyfile=str(self.age_key),
                sops_authority_sops_binary=self.sops,
            )
        play = self.work / "play.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost", "gather_facts": False, "environment": self.docker_env,
            "vars": variables, "tasks": [{"ansible.builtin.include_role": role, "no_log": True}],
        }]))
        result = run_local_playbook(ROOT, self.work, play, extra_args=["-vvv", *(["--check"] if check else [])])
        output = result.stdout + result.stderr
        credentials = (self.admin, self.alice, self.bob, self.rotated_bob)
        values = [self.cookie_secret, *(self.basic(pair) for pair in credentials),
                  *(value for pair in credentials for value in pair)]
        self.require(not any(encoded in output for value in values
                             for encoded in (value, quote(value, safe=""), quote_plus(value),
                                             base64.b64encode(value.encode()).decode())),
                     f"{phase}: fixture credential present in Ansible output")
        expected_status = 2 if wrong_grant is not None or topology_refused else 0
        self.require(result.returncode == expected_status, f"{phase}: unexpected Ansible exit status")

        def probe_reported(name, outcome):
            return re.search(rf"(?m)^TASK \[livesync : {re.escape(name)}\][^\n]*\n"
                             rf"(?:(?!TASK |PLAY RECAP ).*\n)*?^{outcome}: \[localhost\]", output)

        vault_probe = "Confirm effective LiveSync vault read or authorization denial"
        if wrong_grant is not None:
            self.require(probe_reported(vault_probe, "failed"), "Negative control did not fail at the vault access probe")
        elif topology_refused:
            self.require(probe_reported("Require LiveSync to run exclusively on the named internal bridge", "fatal"),
                         f"{phase}: did not fail at the topology assertion")
            self.require("Set the verified LiveSync CouchDB admin URL" not in output
                         and "Wait for CouchDB internal endpoint" not in output
                         and "Check whether CouchDB _users" not in output,
                         f"{phase}: reached CouchDB before topology verification")
        elif check:
            for observation in ("Inspect LiveSync container on the local Docker engine",
                                "Inspect the named LiveSync bridge on the local Docker engine",
                                "Wait for CouchDB internal endpoint to become ready"):
                self.require(probe_reported(observation, "skipping"), f"{phase}: did not skip {observation}")
        else:
            for probe in ("Confirm authenticated non-admin LiveSync session", vault_probe):
                self.require(probe_reported(probe, "ok"), f"{phase}: verifier did not run successfully: {probe}")
        recap = re.search(r"(?m)^localhost\s+:.*?\bchanged=(\d+)", output)
        self.require(recap, f"{phase}: Ansible recap was not found")
        return int(recap.group(1))

    def snapshot(self):
        databases = self.get("/_all_dbs", self.admin)
        self.require(databases[0] == 200, "Could not read fixture database catalog")
        return (
            databases[1],
            tuple((status, body.get("_rev")) for status, body in (
                self.get(f"/_users/org.couchdb.user:{name}", self.admin) for name, _ in (self.alice, self.bob)
            )),
            tuple(self.get(f"/{quote(vault, safe='')}/_security", self.admin)
                  for vault in (self.shared, self.private)),
        )

    def verify_access(self, bob, *, shared_grant):
        for credentials, grants in ((self.alice, [self.shared]),
                                    (bob, [self.private] + ([self.shared] if shared_grant else []))):
            status, session = self.get("/_session", credentials)
            self.require(status == 200 and session.get("userCtx") == {"name": credentials[0], "roles": []},
                         "Fixture credentials did not establish the expected non-admin session")
            for vault in (self.shared, self.private):
                status, result = self.get(f"/{quote(vault, safe='')}/_all_docs?limit=0", credentials)
                if vault in grants:
                    self.require(status == 200 and result.get("rows") == [], "Expected vault read was not allowed")
                else:
                    self.require(status == 403 and result == DENIAL, "Expected vault authorization denial was absent")

    def test_create_noop_check_mode_rotation_grant_removal_and_privacy(self):
        empty = self.snapshot()
        self.require(self.role("empty check mode", check=True) == 0 and self.snapshot() == empty,
                     "Check mode changed fresh CouchDB state")
        self.require(self.role("initial apply") > 0, "Initial apply did not converge fixture state")
        self.verify_access(self.bob, shared_grant=True)
        initial = self.snapshot()
        self.require(self.role("initial no-op") == 0 and self.snapshot() == initial,
                     "Identical inventory changed user revisions, vault security, or database catalog")
        self.require(self.role("rotation check mode", check=True, rotated=True) == 0 and self.snapshot() == initial,
                     "Check mode changed populated CouchDB state")
        self.require(self.role("rotation and grant removal", rotated=True) > 0,
                     "Rotation did not converge fixture state")
        self.require(self.get("/_session", self.bob)[0] == 401, "Rotated password still authenticates")
        self.verify_access(self.rotated_bob, shared_grant=False)
        rotated = self.snapshot()
        self.require(self.role("rotated no-op", rotated=True) == 0 and self.snapshot() == rotated,
                     "Rotated inventory was not idempotent")
        self.role("unexpected denial control", rotated=True, wrong_grant=dict(name=self.shared, users=[self.bob[0]]))
        self.role("unexpected permit control", rotated=True, wrong_grant=dict(name=self.private, users=[self.alice[0]]))

    def test_refuses_unverified_docker_topology_before_http(self):
        before = self.snapshot()
        self.role("missing named network", topology_refused=True, network_name=self.project + "_missing")
        self.role("missing container", topology_refused=True, absent_container=True)
        self.require(self.snapshot() == before, "Missing topology changed CouchDB state")

        for internal in (True, False):
            with self.alternate_bridge(internal=internal) as alternate:
                if internal:
                    self.role("extra network membership", topology_refused=True)
                    self.require(self.snapshot() == before, "Extra membership changed CouchDB state")
                self.docker("network", "disconnect", self.network, self.project)
                try:
                    self.role("wrong-name membership" if internal else "named noninternal bridge",
                              topology_refused=True, network_name=self.network if internal else alternate)
                finally:
                    self.docker("network", "connect", "--ip", self.address, self.network, self.project)
            self.require(self.snapshot() == before, "Unverified bridge changed CouchDB state")


class PrivateResult(unittest.TextTestResult):
    def addError(self, test, error):
        # Exception details from subprocesses or HTTP may contain fixture material.
        super().addError(test, (RuntimeError, RuntimeError(f"Fixture raised {error[0].__name__}"), None))


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=1, testRunner=unittest.TextTestRunner(resultclass=PrivateResult))
