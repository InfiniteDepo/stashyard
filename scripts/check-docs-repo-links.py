#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Checks that every absolute link into this repository's main branch in the documentation
# (https://github.com/InfiniteDepo/stashyard/blob/main/<path> or .../tree/main/<path>, in docs/**/*.md, docs/llms.txt
# and docs/llms-full.txt) names a file or directory that git tracks. mkdocs --strict checks relative links only, so
# without this a page could point readers and AI assistants at a file that is not on main.
#
# Usage: scripts/check-docs-repo-links.py [DOCS_DIR]   (default: docs; run from the repository root)
import pathlib
import re
import subprocess
import sys
import urllib.parse

LINK = re.compile(r"https://github\.com/infinitedepo/stashyard/(?:blob|tree)/main/([^\s)\]>\"'`#?]+)", re.I)


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout.decode()
    files = {f for f in out.split("\0") if f}
    dirs = {str(p) for f in files for p in pathlib.PurePosixPath(f).parents if str(p) != "."}
    return files, dirs


def main():
    docs = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "docs")
    files, dirs = tracked()
    sources = sorted(p for p in docs.rglob("*") if p.suffix in (".md", ".txt") and p.is_file())
    problems, count = [], 0
    for src in sources:
        for n, line in enumerate(src.read_text(encoding="utf-8").splitlines(), start=1):
            for m in LINK.finditer(line):
                count += 1
                path = urllib.parse.unquote(m.group(1)).rstrip(".,;:").rstrip("/")
                if path not in files and path not in dirs:
                    problems.append(f"{src}:{n}: {m.group(0)} names {path}, which is not in the repository")
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} broken repository link(s)")
        return 1
    print(f"docs repository links: {count} links in {len(sources)} files ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
