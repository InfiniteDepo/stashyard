# SPDX-License-Identifier: Apache-2.0
"""MkDocs hook (mkdocs.yml, hooks:) that prepares the structured data of each page for overrides/main.html.

Every page gets a schema.org BreadcrumbList; the home page also gets a SoftwareApplication; a page whose front matter
sets ``faq_schema: true`` (docs/faq.md) also gets a FAQPage built from its rendered questions: every ``h2`` or ``h3``
whose text ends with "?" is a question, and its answer is the text up to the next heading. The FAQ is generated
from the page, so it cannot drift from what the page says. A FAQ page without questions fails the build.

The template reads ``seo_jsonld``, a list of JSON strings, each safe to place inside a <script> element.
scripts/check-docs-seo.py checks the result in the built site.
"""

import html
import json
import re
from html.parser import HTMLParser

from mkdocs.exceptions import PluginError

REPOSITORY = "https://github.com/InfiniteDepo/stashyard"
LICENSE = "https://www.apache.org/licenses/LICENSE-2.0"

# FAQ entries by page source path, filled by on_page_content and read by on_page_context.
_faqs = {}


class _Sections(HTMLParser):
    """Splits rendered page HTML into (heading level, heading text, text up to the next heading)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sections = []  # [level, heading, [text parts]]
        self._heading = None  # [level, [text parts]] while inside a heading
        self._skip = 0  # depth inside permalink anchors (<a class="headerlink">), whose "¶" is not text

    def handle_starttag(self, tag, attrs):
        if re.fullmatch(r"h[1-6]", tag):
            self._heading = [int(tag[1]), []]
        elif tag == "a" and "headerlink" in (dict(attrs).get("class") or ""):
            self._skip += 1
        elif tag in ("p", "li", "br", "pre", "tr") and self.sections:
            self.sections[-1][2].append(" ")

    def handle_endtag(self, tag):
        if self._heading and tag == f"h{self._heading[0]}":
            self.sections.append([self._heading[0], _squash("".join(self._heading[1])), []])
            self._heading = None
        elif tag == "a" and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        if self._heading:
            self._heading[1].append(data)
        elif self.sections:
            self.sections[-1][2].append(data)


def _squash(text):
    return re.sub(r"\s+", " ", text).strip()


def _faq_entries(page_html):
    parser = _Sections()
    parser.feed(page_html)
    parser.close()
    entries = []
    for level, heading, parts in parser.sections:
        if level in (2, 3) and heading.endswith("?"):
            answer = _squash("".join(parts))
            if not answer:
                raise PluginError(f"FAQ question without an answer: {heading!r}")
            entries.append((heading, answer))
    return entries


def _json(data):
    # Escape <, > and & so no value can end the <script> element or open a comment inside it.
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def on_page_content(page_html, page, config, files):
    if page.meta.get("faq_schema"):
        entries = _faq_entries(page_html)
        if not entries:
            raise PluginError(f"{page.file.src_uri} sets faq_schema but has no h2/h3 headings ending with '?'")
        _faqs[page.file.src_uri] = entries
    return page_html


def on_page_context(context, page, config, nav):
    site_url = config["site_url"]
    if not site_url:
        raise PluginError("site_url must be set: canonical URLs and structured data need it")
    description = page.meta.get("description") or config["site_description"]
    blocks = []

    if page.is_homepage:
        blocks.append({
            "@context": "https://schema.org",
            # SoftwareSourceCode too, so codeRepository is a known property of the item.
            "@type": ["SoftwareApplication", "SoftwareSourceCode"],
            "name": config["site_name"],
            "description": description,
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Linux, Kubernetes, Docker",
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "license": LICENSE,
            "url": site_url,
            "codeRepository": REPOSITORY,
            "downloadUrl": f"{REPOSITORY}/releases",
            "programmingLanguage": "Go",
        })

    crumbs = [("Home", site_url)]
    if not page.is_homepage:
        crumbs.append((html.unescape(page.title or ""), page.canonical_url))
    blocks.append({
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": i, "name": name, "item": url}
            for i, (name, url) in enumerate(crumbs, start=1)
        ],
    })

    faq = _faqs.get(page.file.src_uri)
    if faq:
        blocks.append({
            "@context": "https://schema.org",
            "@type": "FAQPage",
            "mainEntity": [
                {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}}
                for q, a in faq
            ],
        })

    context["seo_jsonld"] = [_json(b) for b in blocks]
    return context
