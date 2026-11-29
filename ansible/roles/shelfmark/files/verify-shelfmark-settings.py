"""Qualify managed Shelfmark settings in an isolated copy with native readers."""

import contextlib
import json
import os
import pathlib
import sqlite3
import sys
import tempfile

POLICY_EXTRA_KEYS = {
    'QBITTORRENT_CATEGORY',
    'QBITTORRENT_CATEGORY_AUDIOBOOK',
    'PROWLARR_TORRENT_ACTION',
}


def _load_native_runtime():
    from shelfmark.core.config import config
    from shelfmark.download.clients.settings import _test_qbittorrent_connection, _test_sabnzbd_connection
    from shelfmark.metadata_providers.hardcover import _test_hardcover_connection
    from shelfmark.release_sources.prowlarr.settings import _test_prowlarr_connection

    return config, (
        _test_qbittorrent_connection,
        _test_sabnzbd_connection,
        _test_prowlarr_connection,
        _test_hardcover_connection,
    )


def verify_settings(
    payload,
    *,
    config_root=pathlib.Path('/config'),
    runtime_loader=_load_native_runtime,
    env=None,
):
    target_env = os.environ if env is None else env
    # Native startup writes environment defaults back to settings.
    # Use a private copy, never import the reader against live state.
    with tempfile.TemporaryDirectory(prefix='shelfmark-verify-') as directory:
        root = pathlib.Path(directory)
        (root / 'plugins').mkdir()
        for tab, values in payload['documents'].items():
            target = root / 'plugins' / (tab + '.json')
            if payload['persisted']:
                source = config_root / 'plugins' / (tab + '.json')
                target.write_bytes(source.read_bytes())
            else:
                target.write_text(json.dumps(values))
            target.chmod(0o600)
        # Snapshot user overrides without importing a native writer against live state.
        users_db = config_root / 'users.db'
        with contextlib.closing(sqlite3.connect(f'file:{users_db}?mode=ro', uri=True)) as source:
            with contextlib.closing(sqlite3.connect(root / 'users.db')) as target:
                source.backup(target)
                user_ids = [row[0] for row in target.execute('SELECT id FROM users')]
        if not payload['persisted']:
            # The running container may still have the previous Compose defaults.
            for fields in payload['expected'].values():
                for key in fields:
                    target_env.pop(key, None)
            target_env.pop('INGEST_DIR', None)  # Native DESTINATION environment alias.
        target_env['CONFIG_DIR'] = directory
        target_env['LOG_ROOT'] = directory
        config, tests = runtime_loader()
        policy_keys = set(payload['expected'].get('downloads', {})) | POLICY_EXTRA_KEYS
        for fields in payload['expected'].values():
            for key, value in fields.items():
                if config.get(key) != value:
                    raise ValueError('effective setting differs')
                if payload['persisted'] and key in policy_keys and config.is_from_env(key):
                    raise ValueError('environment shadows managed native policy')
                for user_id in user_ids:
                    if config.get(key, user_id=user_id) != value:
                        raise ValueError('user override shadows managed setting')
        # Hardcover also saves connection metadata, but only in this private copy.
        for test in tests:
            if not test().get('success'):
                raise ValueError('native connection test failed')


def main():
    try:
        verify_settings(json.load(sys.stdin))
        print('shelfmark_settings_and_connections=verified')
    except Exception:
        print('shelfmark_settings_and_connections=failed', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
