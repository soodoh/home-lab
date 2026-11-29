"""Shared Restic repository primitives and snapshot-evidence interpretation.

Owns native snapshot tag/copy semantics, repository config and inventory parsing,
Proton runuser invocation, and restore snapshot verification without making
admission policy decisions.
"""

from __future__ import annotations

import json
import re
from typing import Any

HEX = re.compile(r'^[0-9a-f]{64}$')
DAILY = 'cadence=daily'
FULL = 'format=full-v2'
COMPLETE = 'complete=full-v2'


def tags(snapshot: dict[str, Any]) -> set[str]:
    values = snapshot.get('tags')
    if values is None:  # Restic may serialize an empty tag list as null.
        return set()
    if not isinstance(values, list) or any(not isinstance(tag, str) for tag in values):
        raise ValueError('snapshot_tags')
    return set(values)


def format_tags(snapshot_tags: set[str]) -> set[str]:
    return {tag for tag in snapshot_tags if tag.startswith('format=')}


def daily_kind(snapshot_tags: set[str]) -> str | None:
    if DAILY not in snapshot_tags:
        return None
    formats = format_tags(snapshot_tags)
    if not formats:
        return 'legacy'
    if formats == {FULL} and COMPLETE in snapshot_tags:
        return 'complete'
    return None


def same_copy(source: dict[str, Any], candidate: dict[str, Any]) -> bool:
    # Retagging rewrites the snapshot ID. Copy preserves the earliest original ID.
    return (
        candidate.get('original') == source.get('original', source['id'])
        and tags(candidate) == tags(source)
        and all(candidate.get(key) == source.get(key) for key in ('time', 'tree', 'paths'))
    )


def snapshot_id(snapshot: dict[str, Any]) -> str:
    value = snapshot.get('id')
    if not isinstance(value, str) or HEX.fullmatch(value) is None:
        raise ValueError('snapshot_id')
    return value


def parse_snapshots(raw: str, *, require_ids: bool = True) -> list[dict[str, Any]]:
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError('snapshot_inventory') from error
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('snapshot_inventory')
    if require_ids and any(not isinstance(row.get('id'), str) or HEX.fullmatch(row['id']) is None for row in rows):
        raise ValueError('snapshot_inventory')
    return rows


def find_unique_copy(source: dict[str, Any], candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    snapshot_id(source)
    matches = [row for row in candidates if same_copy(source, row)]
    if len(matches) > 1:
        raise ValueError('snapshot_mapping_ambiguous')
    return matches[0] if matches else None


def verify_repository_config(
    raw: str,
    expected_id: str,
    *,
    require_chunker: bool = False,
) -> dict[str, Any]:
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError('repository_id') from error
    if not isinstance(config, dict) or config.get('id') != expected_id:
        raise ValueError('repository_id')
    if require_chunker and not isinstance(config.get('chunker_polynomial'), str):
        raise ValueError('repository_chunker')
    return config


def build_proton_runuser_argv(
    restic_argv: list[str],
    environment: dict[str, str],
) -> list[str]:
    return [
        '/usr/sbin/runuser',
        '--user',
        'restic-proton',
        '--',
        '/usr/bin/env',
        *(f'{key}={value}' for key, value in environment.items()),
        *restic_argv,
    ]


def verify_snapshot_for_restore(
    repository_json: str,
    snapshot_json: str,
    *,
    expected_snapshot_id: str,
    expected_repository_id: str,
    expected_policy_sha256: str,
    expected_artifact_sha256: str,
    expected_original_snapshot_id: str = '',
) -> str:
    """Validate repository, snapshot ancestry, policy/artifact tags, and format."""
    try:
        repository = json.loads(repository_json)
    except json.JSONDecodeError as error:
        raise ValueError('exact Restic repository identity was not found') from error
    if not isinstance(repository, dict) or repository.get('id') != expected_repository_id:
        raise ValueError('exact Restic repository identity was not found')
    try:
        rows = json.loads(snapshot_json)
    except json.JSONDecodeError as error:
        raise ValueError('exact Restic snapshot identity was not found') from error
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict) or rows[0].get('id') != expected_snapshot_id:
        raise ValueError('exact Restic snapshot identity was not found')
    snapshot = rows[0]
    if expected_original_snapshot_id and snapshot.get('original') != expected_original_snapshot_id:
        raise ValueError('Restic copied snapshot ancestry differs')
    snapshot_tags = tags(snapshot)
    required = {
        DAILY,
        f'policy={expected_policy_sha256}',
        f'artifact={expected_artifact_sha256}',
    }
    if not required <= snapshot_tags:
        raise ValueError('Restic snapshot policy or artifact identity differs')
    formats = format_tags(snapshot_tags)
    if formats and formats != {FULL}:
        raise ValueError('unsupported or conflicting capture format')
    if formats:
        if COMPLETE not in snapshot_tags:
            raise ValueError('incomplete capture cannot be restored as a qualified backup')
        return 'full-v2'
    return 'legacy'
