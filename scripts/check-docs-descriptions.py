#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Checks the front matter of every documentation page (docs/**/*.md), which search engines and social previews show:
#   - each page has a title and a description;
#   - each description is 150 to 160 characters long, the length search results show in full;
#   - no two pages share a description or a title;
#   - the <title> of the pages people search for fits in a search result (60 characters): the home page's title is
#     its <title> as is, and the FAQ, use case, comparison and format pages' titles get " - Stashyard" appended.
# docs/requirements.md is the project's specification and is left as written; it falls back to site_description.
#
# Usage: scripts/check-docs-descriptions.py [DOCS_DIR]   (default: docs). Needs PyYAML, which MkDocs installs.
import pathlib
import sys

import yaml

EXCLUDED = {"requirements.md"}
MIN_LEN, MAX_LEN = 150, 160
MAX_TITLE = 60
SUFFIX = " - Stashyard"  # what the theme appends to every title but the home page's (overrides/main.html)


def html_title(rel, title):
    """The <title> a page gets, for the pages whose length is checked; None for the others."""
    if rel == "index.md":
        return title
    if rel == "faq.md" or rel.startswith(("compare/", "use-cases/", "formats/")):
        return title + SUFFIX
    return None


def front_matter(path):
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---\n", 4)
    if end < 0:
        return None
    meta = yaml.safe_load(text[4:end])
    return meta if isinstance(meta, dict) else None


def main():
    docs = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "docs")
    problems = []
    seen_desc, seen_title = {}, {}
    pages = sorted(p for p in docs.rglob("*.md") if p.relative_to(docs).as_posix() not in EXCLUDED)
    for path in pages:
        rel = path.relative_to(docs).as_posix()
        meta = front_matter(path)
        if meta is None:
            problems.append(f"{rel}: no front matter (--- title: ... description: ... ---) at the top")
            continue
        title, desc = meta.get("title"), meta.get("description")
        if not isinstance(title, str) or not title.strip():
            problems.append(f"{rel}: no title")
        elif title in seen_title:
            problems.append(f"{rel}: same title as {seen_title[title]}")
        else:
            seen_title[title] = rel
            shown = html_title(rel, title)
            if shown is not None and len(shown) > MAX_TITLE:
                problems.append(f"{rel}: <title> {shown!r} is {len(shown)} characters, over {MAX_TITLE}")
        if not isinstance(desc, str) or not desc.strip():
            problems.append(f"{rel}: no description")
            continue
        if not MIN_LEN <= len(desc) <= MAX_LEN:
            problems.append(f"{rel}: description is {len(desc)} characters, not {MIN_LEN} to {MAX_LEN}")
        if desc in seen_desc:
            problems.append(f"{rel}: same description as {seen_desc[desc]}")
        else:
            seen_desc[desc] = rel
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} problem(s) in {len(pages)} pages")
        return 1
    print(f"docs descriptions: {len(pages)} pages ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
