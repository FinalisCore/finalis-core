#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# Fails on broken relative links in the repository's tracked Markdown files.
# Usage: scripts/ci/check_md_links.py [<file.md> ...]   (no arguments: every tracked *.md)
#
# Checks [text](target) and [label]: target links whose target is a path in the repository: the file
# or directory must exist. External links (http:, https:, mailto:, ...) are not fetched. A #fragment is
# dropped; only the path is checked. Links inside fenced or inline code are ignored.

import os
import re
import subprocess
import sys
from urllib.parse import unquote

INLINE = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFDEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
FENCE = re.compile(r"^\s{0,3}(```|~~~)")
INLINE_CODE = re.compile(r"(`+).*?\1")


def repo_root():
    return subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()


def tracked_markdown(root):
    out = subprocess.check_output(["git", "ls-files", "-z", "*.md"], cwd=root, text=True)
    return [p for p in out.split("\0") if p]


def link_targets(text):
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        line = INLINE_CODE.sub("", line)
        for m in INLINE.finditer(line):
            yield lineno, m.group(1)
        m = REFDEF.match(line)
        if m:
            yield lineno, m.group(1)


def check_file(root, rel):
    path = os.path.join(root, rel)
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    broken = []
    for lineno, target in link_targets(text):
        if SCHEME.match(target) or target.startswith("#") or target.startswith("//"):
            continue
        target_path = unquote(target.split("#", 1)[0].split("?", 1)[0])
        if not target_path:
            continue
        if target_path.startswith("/"):
            resolved = os.path.join(root, target_path.lstrip("/"))
        else:
            resolved = os.path.join(os.path.dirname(path), target_path)
        if not os.path.exists(resolved):
            broken.append((rel, lineno, target))
    return broken


def main(argv):
    root = repo_root()
    files = [os.path.relpath(os.path.abspath(a), root) for a in argv] if argv else tracked_markdown(root)
    files = [f for f in files if f.endswith(".md") and os.path.isfile(os.path.join(root, f))]
    broken = []
    for rel in files:
        broken.extend(check_file(root, rel))
    for rel, lineno, target in broken:
        print(f"{rel}:{lineno}: broken link: {target}")
    print(f"checked {len(files)} Markdown files, {len(broken)} broken relative links")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
