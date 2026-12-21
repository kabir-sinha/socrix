"""Inline <script> and <style> bodies of a page, read with the standard-library HTML parser.
The Content-Security-Policy hashes of the server and of the offline report are computed from them."""
from __future__ import annotations
import base64, hashlib
from html.parser import HTMLParser


class _Inline(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.blocks: dict[str, list[str]] = {"script": [], "style": []}
        self._open: str | None = None

    def handle_starttag(self, tag, attrs):
        if tag in self.blocks and not any(k == "src" for k, _ in attrs):
            self._open = tag
            self.blocks[tag].append("")

    def handle_endtag(self, tag):
        if tag == self._open:
            self._open = None

    def handle_data(self, data):
        if self._open:
            self.blocks[self._open][-1] += data


def inline_blocks(html: str, tag: str) -> list[str]:
    """The bodies of every inline <script> or <style> element, in document order."""
    p = _Inline()
    p.feed(html)
    p.close()
    return p.blocks[tag]


def csp_hash(body: str) -> str:
    """CSP source expression for one inline block."""
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
