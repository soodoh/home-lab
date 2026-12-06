#!/usr/bin/env python3
"""Compare immutable reviewed Compose credential inputs, without a key or checkout."""

import argparse
from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

COMMIT = re.compile(r"[0-9a-f]{40}")
INCLUDE = re.compile(r"\./(services/[a-z0-9-]+\.yml)")
IMAGE = re.compile(r"([a-z0-9][a-z0-9./_-]*(?::[0-9]+)?(?:/[a-z0-9][a-z0-9./_-]*)?):[\w][\w.-]*@sha256:[0-9a-f]{64}", re.ASCII)


class InputRefusal(Exception):
    """A bounded reason; Git and YAML diagnostics must not escape the comparison."""


def git(repo, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", repo, *args],
        env={**env, "GIT_NO_LAZY_FETCH": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode:
        raise InputRefusal("git_object_unavailable")
    return result.stdout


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
    args = parser.parse_args()
    try:
        match(args.repo, args.reviewed, args.selected, allow_image_only=args.allow_image_only)
    except InputRefusal as exc:
        print(f"compose_credential_inputs=refused reason={exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        print("compose_credential_inputs=refused reason=unreadable_inputs", file=sys.stderr)
        return 1
    print("compose_credential_inputs=matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
