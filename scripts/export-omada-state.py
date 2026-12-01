#!/usr/bin/env python3
"""Read the selected Omada domain; never project credential-bearing documents."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import ssl
import stat
import tempfile
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse


class RoutedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, connect_host: str, port: int, context: ssl.SSLContext):
        super().__init__(host, port=port, context=context, timeout=30)
        self.connect_host = connect_host

    def connect(self) -> None:
        raw = socket.create_connection((self.connect_host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class Omada:
    def __init__(self, url: str, connect_host: str, username: str, password: str):
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise SystemExit("OMADA_URL must be an HTTPS origin without a path")
        context = ssl.create_default_context()
        self.connection = RoutedHTTPSConnection(
            parsed.hostname, connect_host, parsed.port or 443, context
        )
        self.cookie = ""
        self.token = ""
        info = self.request("GET", "/api/info", authenticated=False)
        self.controller_id = required_string(info, "omadacId")
        self.controller_version = required_string(info, "controllerVer")
        login = self.request(
            "POST",
            f"/{self.controller_id}/api/v2/login",
            {"username": username, "password": password},
            authenticated=False,
        )
        self.token = required_string(login, "token")

    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None, *, authenticated: bool = True
    ) -> Any:
        headers = {"Content-Type": "application/json"}
        if authenticated:
            headers["Csrf-Token"] = self.token
            if self.cookie:
                headers["Cookie"] = self.cookie
        payload = json.dumps(body, separators=(",", ":")) if body is not None else None
        self.connection.request(method, path, body=payload, headers=headers)
        response = self.connection.getresponse()
        raw = response.read()
        if response.status < 200 or response.status >= 300:
            raise SystemExit(f"Omada HTTP request failed with status {response.status}")
        cookies = SimpleCookie()
        for value in response.headers.get_all("Set-Cookie", []):
            cookies.load(value)
        if cookies:
            self.cookie = "; ".join(f"{key}={morsel.value}" for key, morsel in cookies.items())
        try:
            envelope = json.loads(raw)
        except json.JSONDecodeError as error:
            raise SystemExit("Omada returned invalid JSON") from error
        if envelope.get("errorCode") != 0:
            raise SystemExit(f"Omada API request failed with code {envelope.get('errorCode')}")
        return envelope.get("result")

    def list_all(self, path: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            query = urlencode({"currentPage": page, "currentPageSize": 100})
            result = self.request("GET", f"{path}?{query}")
            if isinstance(result, list):
                if page != 1 or not all(isinstance(item, dict) for item in result):
                    raise SystemExit("Omada list response has an unexpected shape")
                return result
            if not isinstance(result, dict) or not isinstance(result.get("data"), list):
                raise SystemExit("Omada list response has an unexpected shape")
            chunk = result["data"]
            if not all(isinstance(item, dict) for item in chunk):
                raise SystemExit("Omada list response has an unexpected shape")
            if page == 1 and not any(
                key in result for key in ("currentPage", "currentSize", "totalRows")
            ):
                # Native WLAN endpoints return a complete data envelope without
                # pagination metadata; do not invent a missing totalRows value.
                return chunk
            items.extend(chunk)
            total = result.get("totalRows")
            if type(total) is not int or total < len(items) or (not chunk and len(items) < total):
                raise SystemExit("Omada list response has an incomplete inventory")
            if len(items) == total:
                return items
            page += 1


def required_string(value: Any, key: str) -> str:
    if not isinstance(value, dict) or not isinstance(value.get(key), str) or not value[key]:
        raise SystemExit(f"Omada response is missing {key}")
    return value[key]


def normalize_mac(value: Any) -> str:
    if not isinstance(value, str):
        raise SystemExit("Omada reservation has an invalid MAC")
    compact = value.replace(":", "").replace("-", "").replace(".", "").upper()
    if len(compact) != 12 or any(character not in "0123456789ABCDEF" for character in compact):
        raise SystemExit("Omada reservation has an invalid MAC")
    return "-".join(compact[index : index + 2] for index in range(0, 12, 2))


def normalize_port_forward(value: dict[str, Any]) -> dict[str, Any]:
    protocols = {0: "tcp_udp", 1: "tcp", 2: "udp"}
    protocol = value.get("protocol")
    if protocol not in protocols:
        raise SystemExit("Omada port forward has an invalid protocol")
    wan_port_ids = value.get("interfaceWanPortId")
    if not isinstance(wan_port_ids, list) or not wan_port_ids or not all(
        isinstance(port_id, str) and port_id for port_id in wan_port_ids
    ):
        raise SystemExit("Omada port forward has invalid WAN port bindings")
    if not isinstance(value.get("status"), bool) or not isinstance(value.get("dMZ"), bool):
        raise SystemExit("Omada port forward has invalid boolean settings")
    return {
        "id": required_string(value, "id"),
        "name": required_string(value, "name"),
        "enable": value["status"],
        "external_port": required_string(value, "externalPort"),
        "forward_ip": required_string(value, "forwardIp"),
        "forward_port": required_string(value, "forwardPort"),
        "protocol": protocols[protocol],
        "wan_port_ids": wan_port_ids,
        "dmz": value["dMZ"],
    }


def build_export(client: Omada, site_name: str, network_name: str) -> dict[str, Any]:
    sites = client.list_all(f"/{client.controller_id}/api/v2/sites")
    matching_sites = [site for site in sites if site.get("name") == site_name]
    if len(matching_sites) != 1:
        raise SystemExit("exactly one Omada site must match --site")
    site = matching_sites[0]
    site_id = required_string(site, "id")
    canonical_site_name = required_string(site, "name")

    base = f"/{client.controller_id}/api/v2/sites/{site_id}"
    networks = client.list_all(f"{base}/setting/lan/networks")
    matching_networks = [network for network in networks if network.get("name") == network_name]
    if len(networks) != 1 or len(matching_networks) != 1:
        raise SystemExit("the selected Omada site must contain exactly the managed network")
    network = matching_networks[0]
    network_id = required_string(network, "id")
    dhcp = network.get("dhcpSettings")
    if not isinstance(dhcp, dict):
        raise SystemExit("Omada network is missing DHCP settings")
    options = dhcp.get("options", [])
    if not isinstance(options, list) or any(
        not isinstance(option, dict)
        or not isinstance(option.get("code"), int)
        or not isinstance(option.get("type"), int)
        or not isinstance(option.get("value"), str)
        for option in options
    ):
        raise SystemExit("Omada network has invalid DHCP options")

    reservations = client.list_all(f"{base}/setting/service/dhcp")
    selected_reservations = [reservation for reservation in reservations if reservation.get("netId") == network_id]
    if len(selected_reservations) != len(reservations):
        raise SystemExit("the selected Omada site has reservations outside the managed network")
    port_forwards = client.list_all(f"{base}/setting/transmission/portForwardings")
    wireless = []
    for group in client.list_all(f"{base}/setting/wlans"):
        group_id = required_string(group, "id")
        for ssid in client.list_all(f"{base}/setting/wlans/{group_id}/ssids"):
            wireless.append({
                "id": required_string(ssid, "id"),
                "wlan_group_id": group_id,
                "name": required_string(ssid, "name"),
            })
    gateways = [
        device for device in client.list_all(f"{base}/devices")
        if device.get("type") == "gateway"
    ]
    if len(gateways) != 1:
        raise SystemExit("the selected Omada site must contain exactly one managed gateway")

    export = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "controller_version": client.controller_version,
        "site": {"id": site_id, "name": canonical_site_name},
        "network": {
            "id": network_id,
            "name": required_string(network, "name"),
            "vlan_id": network.get("vlan"),
            "gateway_subnet": required_string(network, "gatewaySubnet"),
            "dhcp_enabled": dhcp.get("enable"),
            "dhcp_start": required_string(dhcp, "ipaddrStart"),
            "dhcp_end": required_string(dhcp, "ipaddrEnd"),
            "dhcp_options": [
                {"code": option["code"], "type": option["type"], "value": option["value"]}
                for option in options
            ],
        },
        "reservations": sorted(
            (
                {
                    "name": reservation.get("name") or reservation.get("clientName") or "unnamed",
                    "mac": normalize_mac(reservation.get("mac")),
                    "ip": required_string(reservation, "ip"),
                    "enable": reservation.get("status") is True,
                }
                for reservation in selected_reservations
            ),
            key=lambda reservation: reservation["mac"],
        ),
        "wireless_networks": sorted(wireless, key=lambda ssid: ssid["id"]),
        "gateway": {"mac": normalize_mac(gateways[0].get("mac"))},
        "port_forwards": sorted(
            (normalize_port_forward(port_forward) for port_forward in port_forwards),
            key=lambda port_forward: port_forward["id"],
        ),
    }
    if not isinstance(export["network"]["vlan_id"], int):
        raise SystemExit("Omada network VLAN is invalid")
    return export


REPO_ROOT = Path(__file__).resolve().parents[1]


def load_domain(domain_file: Path) -> tuple[str, str, str, str]:
    raw = json.loads(domain_file.read_text(encoding="utf-8")).get("omada_domain", {})
    endpoint = raw.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
        raise SystemExit("Omada domain input lacks an HTTPS endpoint")
    host = urlparse(endpoint).hostname
    if not host:
        raise SystemExit("Omada domain endpoint lacks a hostname")
    site = raw.get("site_name")
    network = raw.get("network_name")
    if not isinstance(site, str) or not site.strip() or not isinstance(network, str) or not network.strip():
        raise SystemExit("Omada domain input requires site_name and network_name")
    return endpoint, host, site, network


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--domain-file", type=Path)
    parser.add_argument("--connect-host")
    parser.add_argument("--site")
    parser.add_argument("--network")
    args = parser.parse_args(argv)

    url = os.environ.get("OMADA_URL", "")
    username = os.environ.get("OMADA_USERNAME", "")
    password = os.environ.get("OMADA_PASSWORD", "")
    if not url or not username or not password:
        raise SystemExit("OMADA_URL, OMADA_USERNAME, and OMADA_PASSWORD are required")

    if args.domain_file is not None:
        endpoint, connect_host, site, network = load_domain(args.domain_file)
        if url != endpoint:
            raise SystemExit("OMADA_URL must match the reviewed Omada endpoint")
    else:
        if not args.connect_host or not args.site or not args.network:
            raise SystemExit("Provide --domain-file or all of --connect-host, --site, and --network")
        connect_host, site, network = args.connect_host, args.site, args.network

    if not args.output.is_absolute() or args.output.is_symlink() or args.output.parent.is_symlink():
        raise SystemExit("--output must be an absolute non-symlink path")
    output = args.output.resolve()
    if output.is_relative_to(REPO_ROOT.resolve()):
        raise SystemExit("--output must remain outside Git")
    if output.exists() and output.is_dir():
        raise SystemExit("--output must not be a directory")
    try:
        parent_stat = output.parent.lstat()
    except FileNotFoundError:
        raise SystemExit("--output parent directory must already exist as an owned mode-0700 directory") from None
    if (
        not stat.S_ISDIR(parent_stat.st_mode)
        or parent_stat.st_uid != os.geteuid()
        or stat.S_IMODE(parent_stat.st_mode) != 0o700
    ):
        raise SystemExit("--output parent directory must be an owned mode-0700 directory")
    try:
        target_stat = output.lstat()
    except FileNotFoundError:
        target_stat = None
    if target_stat is not None and (
        not stat.S_ISREG(target_stat.st_mode)
        or target_stat.st_nlink != 1
        or target_stat.st_uid != os.geteuid()
        or stat.S_IMODE(target_stat.st_mode) != 0o600
    ):
        raise SystemExit("--output existing target must be an owned mode-0600 regular file with a single link")

    client = Omada(url, connect_host, username, password)
    export = build_export(client, site, network)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=output.parent, delete=False) as temporary:
            temporary_path = Path(temporary.name)
            json.dump(export, temporary, indent=2)
            temporary.write("\n")
        temporary_path.chmod(0o600)
        temporary_path.replace(output)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    print(
        "omada_export=created "
        f"reservations={len(export['reservations'])} "
        f"port_forwards={len(export['port_forwards'])} "
        f"wireless_networks={len(export['wireless_networks'])}"
    )


if __name__ == "__main__":
    main()
