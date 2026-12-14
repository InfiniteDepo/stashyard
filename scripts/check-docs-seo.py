#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Checks the search and social metadata of the built documentation site (mkdocs build; overrides/main.html and
# hooks/seo.py write it):
#   - every <script type="application/ld+json"> parses as JSON, with the keys its schema.org type needs:
#     SoftwareApplication on the home page, a BreadcrumbList on every page, a FAQPage of 15 to 25 questions on the
#     FAQ;
#   - every page has a description, a canonical link and og:url under the site URL, Open Graph and Twitter card
#     tags, and an absolute og:image that exists in the built site;
#   - no page and no robots.txt asks search engines not to index it;
#   - the sitemap lists every page under the site URL.
#
# Usage: scripts/check-docs-seo.py [SITE_DIR] [SITE_URL]
#   (default: site and https://infinitedepo.github.io/stashyard/, mkdocs.yml's default site_url)
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

DEFAULT_SITE_URL = "https://infinitedepo.github.io/stashyard/"
FAQ_PAGE = "faq/index.html"
FAQ_MIN, FAQ_MAX = 15, 25
META_PROPERTIES = ("og:title", "og:description", "og:url", "og:type", "og:image")
META_NAMES = ("description", "twitter:card", "twitter:title", "twitter:description")


class Head(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta = {}  # name or property -> [content, ...]
        self.links = []  # (rel, href)
        self.jsonld = []  # script bodies
        self._in_jsonld = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta":
            key = a.get("property") or a.get("name")
            if key:
                self.meta.setdefault(key.lower(), []).append(a.get("content") or "")
        elif tag == "link":
            self.links.append(((a.get("rel") or "").lower(), a.get("href") or ""))
        elif tag == "script" and (a.get("type") or "").lower() == "application/ld+json":
            self._in_jsonld, self._buf = True, []

    def handle_endtag(self, tag):
        if tag == "script" and self._in_jsonld:
            self.jsonld.append("".join(self._buf))
            self._in_jsonld = False

    def handle_data(self, data):
        if self._in_jsonld:
            self._buf.append(data)


def types_of(block):
    t = block.get("@type")
    return set(t) if isinstance(t, list) else {t}


def need(block, keys, where, problems):
    for k in keys:
        if block.get(k) in (None, "", [], {}):
            problems.append(f"{where}: {'/'.join(sorted(map(str, types_of(block))))} lacks {k}")


def check_block(block, where, site_url, problems):
    if block.get("@context") != "https://schema.org":
        problems.append(f"{where}: JSON-LD @context is not https://schema.org")
    types = types_of(block)
    if "SoftwareApplication" in types:
        need(block, ("name", "description", "applicationCategory", "operatingSystem", "offers", "license", "url",
                     "codeRepository", "downloadUrl"), where, problems)
        offers = block.get("offers") or {}
        if str(offers.get("price")) != "0" or offers.get("priceCurrency") != "USD":
            problems.append(f"{where}: SoftwareApplication offers must be price 0 USD")
    if "BreadcrumbList" in types:
        items = block.get("itemListElement") or []
        if not items:
            problems.append(f"{where}: BreadcrumbList has no items")
        for i, item in enumerate(items, start=1):
            if item.get("@type") != "ListItem" or item.get("position") != i or not item.get("name"):
                problems.append(f"{where}: BreadcrumbList item {i} needs @type ListItem, position {i} and a name")
            if not str(item.get("item", "")).startswith(site_url):
                problems.append(f"{where}: BreadcrumbList item {i} is not a URL under {site_url}")
    if "FAQPage" in types:
        entities = block.get("mainEntity") or []
        for q in entities:
            answer = q.get("acceptedAnswer") or {}
            if q.get("@type") != "Question" or not q.get("name") or answer.get("@type") != "Answer" \
                    or not answer.get("text"):
                problems.append(f"{where}: FAQPage entry {q.get('name')!r} needs a Question name and an Answer text")
    return types


def main():
    site = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "site")
    site_url = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_SITE_URL
    if not site_url.endswith("/"):
        site_url += "/"
    problems = []
    pages = sorted(p for p in site.rglob("index.html"))
    if not pages:
        print(f"no pages under {site}: run mkdocs build first")
        return 1
    canonicals = set()
    for path in pages:
        where = path.relative_to(site).as_posix()
        head = Head()
        head.feed(path.read_text(encoding="utf-8"))
        types = []
        for body in head.jsonld:
            try:
                block = json.loads(body)
            except json.JSONDecodeError as e:
                problems.append(f"{where}: JSON-LD does not parse: {e}")
                continue
            if not isinstance(block, dict):
                problems.append(f"{where}: JSON-LD is not an object")
                continue
            types.append(check_block(block, where, site_url, problems))
            if "FAQPage" in types[-1]:
                n = len(block.get("mainEntity") or [])
                if not FAQ_MIN <= n <= FAQ_MAX:
                    problems.append(f"{where}: FAQPage has {n} questions, not {FAQ_MIN} to {FAQ_MAX}")
        count = lambda t: sum(t in ts for ts in types)  # noqa: E731
        if count("BreadcrumbList") != 1:
            problems.append(f"{where}: {count('BreadcrumbList')} BreadcrumbList blocks, want 1")
        if (where == "index.html") != (count("SoftwareApplication") == 1):
            problems.append(f"{where}: SoftwareApplication belongs on the home page, once")
        if (where == FAQ_PAGE) != (count("FAQPage") == 1):
            problems.append(f"{where}: FAQPage belongs on {FAQ_PAGE}, once")

        for key in META_PROPERTIES + META_NAMES:
            values = head.meta.get(key, [])
            if len(values) != 1 or not values[0].strip():
                problems.append(f"{where}: want one non-empty <meta> {key}, found {len(values)}")
        if head.meta.get("twitter:card", [""])[0] != "summary_large_image":
            problems.append(f"{where}: twitter:card is not summary_large_image")
        image = head.meta.get("og:image", [""])[0]
        if not image.startswith(site_url):
            problems.append(f"{where}: og:image is not an absolute URL under {site_url}")
        elif not (site / image[len(site_url):]).is_file():
            problems.append(f"{where}: og:image {image} is not a file in {site}")
        if any("noindex" in v.lower() for k in ("robots", "googlebot") for v in head.meta.get(k, [])):
            problems.append(f"{where}: a robots meta tag says noindex")
        canonical = [href for rel, href in head.links if rel == "canonical"]
        if len(canonical) != 1 or not canonical[0].startswith(site_url):
            problems.append(f"{where}: want one canonical link under {site_url}, found {canonical}")
        elif head.meta.get("og:url", [""])[0] != canonical[0]:
            problems.append(f"{where}: og:url differs from the canonical link")
        else:
            canonicals.add(canonical[0])

    robots = site / "robots.txt"
    if robots.exists() and re.search(r"(?im)^\s*disallow:\s*/\s*$", robots.read_text(encoding="utf-8")):
        problems.append("robots.txt disallows the whole site")
    sitemap = site / "sitemap.xml"
    if not sitemap.exists():
        problems.append("sitemap.xml is missing")
    else:
        ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locs = {e.text.strip() for e in ET.parse(sitemap).getroot().findall("s:url/s:loc", ns)}
        if bad := sorted(u for u in locs if not u.startswith(site_url)):
            problems.append(f"sitemap.xml lists URLs outside {site_url}: {bad[:3]}")
        if missing := sorted(canonicals - locs):
            problems.append(f"sitemap.xml lacks {missing[:3]}")

    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} problem(s) in {len(pages)} pages")
        return 1
    print(f"docs SEO metadata and JSON-LD: {len(pages)} pages ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
