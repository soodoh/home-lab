#!/usr/bin/env python3
"""Compare immutable reviewed Compose credential inputs, without a key or checkout."""

import argparse
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

COMMIT = re.compile(r"[0-9a-f]{40}")
INCLUDE = re.compile(r"\./(services/[a-z0-9-]+\.yml)")
IMAGE = re.compile(r"([a-z0-9][a-z0-9./_-]*(?::[0-9]+)?(?:/[a-z0-9][a-z0-9./_-]*)?):[\w][\w.-]*@sha256:[0-9a-f]{64}", re.ASCII)


class InputRefusal(Exception):
    """A bounded reason; Git and YAML diagnostics must not escape the comparison."""


operation_deadline = ContextVar('operation_deadline', default=float('inf'))


def command_timeout(limit):
    remaining = operation_deadline.get() - time.monotonic()
    if remaining <= 0:
        raise InputRefusal('operation_budget_exhausted')
    return min(remaining, limit)


def git(repo, *args, data=None):
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    options = {'stdin': subprocess.DEVNULL} if data is None else {'input': data}
    result = subprocess.run(
        ['git', '--no-replace-objects', '-c', f'core.attributesFile={os.devnull}', '-C', repo, *args],
        env={**env, 'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0',
             'GIT_ATTR_NOSYSTEM': '1', 'GIT_CONFIG_SYSTEM': os.devnull, 'GIT_CONFIG_GLOBAL': os.devnull},
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=command_timeout(60),
        check=False,
        **options,
    )
    if result.returncode:
        raise InputRefusal("git_object_unavailable")
    return result.stdout


def require_origin(raw):
    raw = raw.decode().splitlines()
    if len(raw) != 1:
        raise InputRefusal('origin_mismatch')
    url = urlsplit(raw[0])
    if raw[0] in {'git@github.com:soodoh/home-lab.git', 'ssh://git@github.com/soodoh/home-lab.git'}:
        return
    if (url.scheme != 'https' or url.hostname != 'github.com' or url.port is not None
            or url.path not in {'/soodoh/home-lab', '/soodoh/home-lab.git'} or url.query or url.fragment):
        raise InputRefusal('origin_mismatch')


def main_tip(repo):
    require_origin(git(repo, 'config', '--local', '--no-includes', '--get-all', 'remote.origin.url'))
    tip = git(repo, 'rev-parse', '--verify', 'refs/remotes/origin/main').decode().strip()
    match(repo, tip, tip)
    return tip


@contextmanager
def directory_fd(path, parent=None):
    # Walk one component at a time, never following a symlink in the clone.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular_file(parent, name):
    command_timeout(60)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InputRefusal('unsupported_checkout_file')
        yield stream


def copy_git_file(parent, name, target):
    with regular_file(parent, name) as source, target.open('wb') as dest:
        while chunk := source.read(1024 * 1024):
            command_timeout(60)
            dest.write(chunk)


def private_object_store(checkout, repo):
    """Copy only SHA-1 object data into a newly initialized, private bare repo."""
    git(repo.parent, 'init', '--bare', '--quiet', '--template=', '--object-format=sha1', repo)
    with directory_fd(checkout) as work, directory_fd('.git', work) as metadata, directory_fd('objects', metadata) as objects:
        dest = repo / 'objects'
        for name in os.listdir(objects):
            if name == 'pack' or re.fullmatch('[0-9a-f]{2}', name):
                target = dest / name
                target.mkdir(exist_ok=True)
                pattern = r'pack-[0-9a-f]{40}\.(pack|idx)' if name == 'pack' else r'[0-9a-f]{38}'
                with directory_fd(name, objects) as source:
                    for item in os.listdir(source):
                        if re.fullmatch(pattern, item):
                            copy_git_file(source, item, target / item)
    # No alternates, grafts, shallow boundaries, replacement refs, hooks, or
    # promisor state are imported. Validate object names as well as connectivity.
    git(repo, 'fsck', '--full', '--no-reflogs', '--no-dangling')


def read_file(parent, name):
    with regular_file(parent, name) as stream:
        return stream.read()


def checkout_ref(metadata, path, packed):
    parts = path.split('/')

    def loose(parent, names):
        if len(names) == 1:
            return read_file(parent, names[0]).rstrip(b'\n')
        with directory_fd(names[0], parent) as child:
            return loose(child, names[1:])

    try:
        value = loose(metadata, parts)
        values = [value]
    except FileNotFoundError:
        suffix = b' ' + path.encode()
        values = [row[:-len(suffix)] for row in packed.splitlines() if row.endswith(suffix)]
    if len(values) != 1 or not re.fullmatch(rb'[0-9a-f]{40}', values[0]):
        raise InputRefusal('checkout_not_clean_main')
    return values[0].decode()


def tree_files(repo, revision):
    files = {}
    for entry in git(repo, 'ls-tree', '-rz', revision).split(b'\0')[:-1]:
        descriptor, name = entry.split(b'\t', 1)
        mode, kind, blob = descriptor.split()
        if kind != b'blob' or mode not in (b'100644', b'100755') or b'.gitattributes' in name.split(b'/'):
            raise InputRefusal('unsupported_source_tree')
        files[name] = (mode, blob)
    return files


def verify_worktree(directory, files, prefix=b''):
    for name in os.listdir(directory):
        if not prefix and name == '.git':
            continue
        path = prefix + os.fsencode(name)
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            with directory_fd(name, directory) as child:
                verify_worktree(child, files, path + b'/')
            continue
        if path not in files:
            raise InputRefusal('checkout_not_clean_main')
        with regular_file(directory, name) as stream:
            info = os.fstat(stream.fileno())
            mode = b'100755' if info.st_mode & stat.S_IXUSR else b'100644'
            digest = hashlib.sha1(f'blob {info.st_size}\0'.encode())
            while chunk := stream.read(1024 * 1024):
                command_timeout(60)
                digest.update(chunk)
        if files.pop(path) != (mode, digest.hexdigest().encode()):
            raise InputRefusal('checkout_not_clean_main')


def clean_checkout(checkout, repo, expected=None):
    # No Git subprocess runs with the clone as its CWD, config, object store,
    # or worktree. Local config is only parsed as stdin with includes disabled.
    with directory_fd(checkout) as work, directory_fd('.git', work) as metadata:
        require_origin(git(repo, 'config', '--file', '-', '--no-includes', '--get-all', 'remote.origin.url',
                           data=read_file(metadata, 'config')))
        try:
            packed = read_file(metadata, 'packed-refs')
        except FileNotFoundError:
            packed = b''
        tip = checkout_ref(metadata, 'refs/remotes/origin/main', packed)
        selected = expected or tip
        match(repo, tip, tip)
        if expected is not None:
            match(repo, expected, expected)
            git(repo, 'merge-base', '--is-ancestor', expected, tip)
        if (read_file(metadata, 'HEAD') != b'ref: refs/heads/main\n'
                or checkout_ref(metadata, 'refs/heads/main', packed) != selected):
            raise InputRefusal('checkout_not_clean_main')
        files = tree_files(repo, selected)
        index_path = repo / 'index'
        try:
            copy_git_file(metadata, 'index', index_path)
            index = git(repo, '-c', 'core.fsmonitor=false', 'ls-files', '--stage', '-v', '-z').split(b'\0')[:-1]
        finally:
            index_path.unlink(missing_ok=True)
        if set(index) != {b'H ' + mode + b' ' + blob + b' 0\t' + name for name, (mode, blob) in files.items()}:
            raise InputRefusal('checkout_not_clean_main')
        verify_worktree(work, files)
        if files:
            raise InputRefusal('checkout_not_clean_main')
    return selected


def archive_tree(repo, revision, destination):
    import io
    import tarfile

    match(repo, revision, revision)
    entries = tree_files(repo, revision)
    # Export attributes can transform or omit inputs. Only an exact regular-file tree is accepted.
    with tarfile.open(fileobj=io.BytesIO(git(repo, 'archive', '--format=tar', revision))) as archive:
        archive.extractall(destination, filter='data')
    if len([path for path in destination.rglob('*') if path.is_file()]) != len(entries):
        raise InputRefusal('source_tree_mismatch')
    for name, (mode, blob) in entries.items():
        path = destination / os.fsdecode(name)
        if not path.is_file() or path.is_symlink():
            raise InputRefusal('source_tree_mismatch')
        data = path.read_bytes()
        digest = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
        if digest != blob.decode():
            raise InputRefusal('source_tree_mismatch')
        path.chmod(0o755 if mode == b'100755' else 0o644)
    # tarfile's data filter leaves directory modes to the caller's umask.
    # Keep the private root unchanged, but let non-root consumers traverse
    # source directories that Compose explicitly bind-mounts into containers.
    for directory in destination.rglob('*'):
        if not directory.is_symlink() and directory.is_dir():
            directory.chmod(0o755)


def fields(node):
    if not isinstance(node, MappingNode):
        raise InputRefusal("unsupported_compose_shape")
    result = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value in result:
            raise InputRefusal("unsupported_compose_shape")
        result[key.value] = value
    return result


def included_files(root):
    document = fields(yaml.compose(root, Loader=yaml.BaseLoader))
    includes = document.get("include")
    if document.keys() != {"include"} or not isinstance(includes, SequenceNode):
        raise InputRefusal("unsupported_compose_shape")
    paths = set()
    for include in includes.value:
        path = INCLUDE.fullmatch(include.value) if isinstance(include, ScalarNode) else None
        if not path or path[1].encode() in paths:
            raise InputRefusal("unsupported_compose_shape")
        paths.add(path[1].encode())
    return paths


def references(root):
    """Count expanded occurrences so a shared image anchor cannot hide a non-image input."""
    counts = Counter()
    pending = [root]
    for _ in range(50_000):
        if not pending:
            return counts
        node = pending.pop()
        counts[node] += 1
        if isinstance(node, MappingNode):
            for key, value in node.value:
                pending.extend((key, value))
        elif isinstance(node, SequenceNode):
            pending.extend(node.value)
    raise InputRefusal("unsupported_compose_shape")


def without_image_versions(content, path):
    text = content.decode("utf-8")
    root = yaml.compose(text, Loader=yaml.BaseLoader)
    model = fields(root)
    images = Counter(
        fields(service).get("image") for service in fields(model.get("services")).values()
    )
    counts = references(root)
    replacements = []
    for node, image_slots in images.items():
        if not isinstance(node, ScalarNode) or node.style is not None:
            continue
        if not (image := IMAGE.fullmatch(node.value)):
            continue
        start, end = node.start_mark.index, node.end_mark.index
        if (
            path == b"services/nextcloud.yml"
            and node is model.get("x-nextcloud-image")
            and text[start:end] == f"&nextcloud-image {node.value}"
            and counts[node] == image_slots + 1
        ):
            start += len("&nextcloud-image ")
        elif text[start:end] != node.value or counts[node] != image_slots:
            continue
        replacements.append((start, end, image[1]))
    for start, end, repository in sorted(replacements, reverse=True):
        # NUL is not legal in the parsed YAML; source text cannot imitate the marker.
        text = text[:start] + repository + ":\0" + text[end:]
    return text


def require_compatible_tree(repo, reviewed, selected):
    diff = git(repo, "diff-tree", "--no-commit-id", "--raw", "-r", "--no-renames", "--no-relative",
               "--ignore-submodules=none", "--no-abbrev", "-z", reviewed, selected)
    if not diff:
        return
    header_and_path = diff.rstrip(b"\0").split(b"\0")
    includes = included_files(git(repo, "cat-file", "blob", f"{reviewed}:docker-compose.yml"))
    for header, path in zip(header_and_path[::2], header_and_path[1::2], strict=True):
        old_mode, new_mode, old_blob, new_blob, status = header[1:].split()
        if status != b"M" or old_mode != b"100644" or new_mode != old_mode or path not in includes:
            raise InputRefusal("reviewed_inputs_changed")
        old = git(repo, "cat-file", "blob", old_blob.decode("ascii"))
        new = git(repo, "cat-file", "blob", new_blob.decode("ascii"))
        if without_image_versions(old, path) != without_image_versions(new, path):
            raise InputRefusal("reviewed_inputs_changed")


def match(repo, reviewed, selected, *, allow_image_only=False):
    for revision in (reviewed, selected):
        if not COMMIT.fullmatch(revision) or git(repo, "cat-file", "-t", revision) != b"commit\n":
            raise InputRefusal("full_commit_required")
    if reviewed != selected:
        if not allow_image_only:
            raise InputRefusal("selected_revision_mismatch")
        require_compatible_tree(repo, reviewed, selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("reviewed", help="full reviewed commit ID")
    parser.add_argument("selected", help="full selected commit ID")
    parser.add_argument("--allow-image-only", action="store_true", help="compare routine source against a reviewed baseline")
    parser.add_argument('--snapshot', type=Path, help='export already fetched reviewed main history to an empty directory')
    args = parser.parse_args()
    try:
        match(args.repo, args.reviewed, args.selected, allow_image_only=args.allow_image_only)
        if args.snapshot is not None:
            tip = main_tip(args.repo)
            git(args.repo, 'merge-base', '--is-ancestor', args.selected, tip)
            if not args.snapshot.is_dir() or any(args.snapshot.iterdir()):
                raise InputRefusal('snapshot_not_empty')
            archive_tree(args.repo, args.selected, args.snapshot)
    except InputRefusal as exc:
        print(f"compose_credential_inputs=refused reason={exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, yaml.YAMLError, RecursionError, subprocess.SubprocessError):
        print("compose_credential_inputs=refused reason=unreadable_inputs", file=sys.stderr)
        return 1
    print("compose_credential_inputs=matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
