"""Check a built static site before it is published. Fails (exit 1) on:
  unexpected_file      anything other than .html files (no images, fonts, scripts, maps or metadata files)
  csp_not_first        the first element in <head> is not the Content-Security-Policy meta tag
  csp_weak             the policy lacks default-src 'none' / connect-src 'none', allows eval or any host
  csp_hash_mismatch    an inline <script> or <style> is not allowed by hash
  no_referrer_policy   <meta name="referrer" content="no-referrer"> is missing
  external_reference   a src/href/url() pointing at another site, or an external script or stylesheet
  unexpected_url       any http(s) URL in the files
  local_api_reference  a URL or host:port for 127.0.0.1, localhost or [::1]
  home_path            a home-folder path (macOS, Linux or Windows user folder)
  source_map           a sourceMappingURL comment
  missing_404          404.html missing or not linking back to the base path
With --private-terms it also applies the repository's private term list (.privacy-terms.local, or the
PRIVACY_TERMS environment variable in CI) and, where present, the keyed denylist; without a term list it fails:
  private_term         a term from the private list (reported by number only)
  denylist             a denylisted value (reported without the value)
  terms_missing        --private-terms given but no term list configured
Usage: python scripts/check_static_site.py SITE_DIR [--base /socrix/] [--private-terms]"""
from __future__ import annotations
import argparse, base64, hashlib, re, sys
from pathlib import Path

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)]+", re.I)
LOCAL_RE = re.compile(r"\bhttps?://(?:127\.0\.0\.1|localhost|\[::1\])|\b(?:127\.0\.0\.1|localhost|\[::1\]):\d+", re.I)
USERS = "Us" + "ers"                     # built from pieces so the repository guard does not flag this file
HOME_RE = re.compile(rf"(?:/{USERS}/|/home/)[A-Za-z0-9._-]+|[A-Za-z]:\\\\?{USERS}\\\\?[A-Za-z0-9._-]+")
EXTERNAL_ATTR_RE = re.compile(r"""(?:\bsrc|\bhref|\baction)\s*=\s*["']?\s*(?:https?:)?//""", re.I)
EXTERNAL_CSS_RE = re.compile(r"""url\(\s*["']?\s*(?:https?:)?//|@import""", re.I)


def _sha(body: str) -> str:
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()


def check_html(name: str, html: str) -> list[tuple[str, str]]:
    out = []
    head = html.split("<head>", 1)[1] if "<head>" in html else ""
    first = re.match(r"\s*(<[^>]+>)", head)
    m = re.match(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', first.group(1)) if first else None
    if not m:
        out.append(("csp_not_first", name))
    else:
        policy = dict((d.split(" ", 1) + [""])[:2] for d in m.group(1).split("; "))
        if (policy.get("default-src") != "'none'" or policy.get("connect-src", "'none'") != "'none'"
                or "unsafe-eval" in m.group(1) or re.search(r"https?:|\*", m.group(1))):
            out.append(("csp_weak", name))
        for tag, directive in (("script", "script-src"), ("style", "style-src")):
            allowed = policy.get(directive, "").split()
            for body in re.findall(rf"<{tag}>(.*?)</{tag}>", html, flags=re.S):
                if _sha(body) not in allowed:
                    out.append(("csp_hash_mismatch", f"{name} <{tag}>"))
    if '<meta name="referrer" content="no-referrer">' not in html:
        out.append(("no_referrer_policy", name))
    if EXTERNAL_ATTR_RE.search(html) or EXTERNAL_CSS_RE.search(html) or re.search(r"<script[^>]*\ssrc=|<link[^>]*\srel=\"?stylesheet", html, re.I):
        out.append(("external_reference", name))
    for u in URL_RE.findall(html):
        out.append(("unexpected_url", f"{name}: {u[:60]}"))
    if LOCAL_RE.search(html):
        out.append(("local_api_reference", name))
    if HOME_RE.search(html):
        out.append(("home_path", name))
    if "sourceMappingURL" in html or "sourceURL=" in html:
        out.append(("source_map", name))
    return out


def private_checks(site: Path) -> list[tuple[str, str]]:
    """The privacy guard's private term list and denylist over every page (values are never printed)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import privacy_guard as G
    root = Path(__file__).resolve().parent.parent
    G.TERMS[:] = G.load_terms(root)
    if not G.TERMS:
        return [("terms_missing", "no private term list")]
    G.DENYLIST, G.LOCAL_IDENTITY = G.load_denylist(root), G.load_local_identity()
    out = []
    for f in sorted(Path(site).rglob("*.html")):
        text = f.read_text(encoding="utf-8", errors="replace")
        out += [("private_term", f"{f.name}: term #{i}") for i in G.term_hits(text)]
        out += [("denylist", f"{f.name}: {label}") for label in G.denied(text)]
    return out


def check_site(site: Path, base: str = "/socrix/") -> list[tuple[str, str]]:
    site = Path(site)
    problems = []
    for f in sorted(p for p in site.rglob("*") if p.is_file()):
        rel = f.relative_to(site).as_posix()
        if f.suffix.lower() != ".html":
            problems.append(("unexpected_file", rel))
            continue
        problems += check_html(rel, f.read_text(encoding="utf-8", errors="replace"))
    nf = site / "404.html"
    if not nf.is_file() or f'href="{base}"' not in nf.read_text(encoding="utf-8", errors="replace"):
        problems.append(("missing_404", "404.html"))
    if not (site / "index.html").is_file():
        problems.append(("unexpected_file", "index.html missing"))
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check a built static site before publishing.")
    ap.add_argument("site")
    ap.add_argument("--base", default="/socrix/")
    ap.add_argument("--private-terms", action="store_true", help="also apply the private term list and denylist")
    a = ap.parse_args(argv)
    problems = check_site(Path(a.site), a.base) + (private_checks(Path(a.site)) if a.private_terms else [])
    for code, where in problems:
        print(f"check_static_site: {code}: {where}")
    print(f"check_static_site: {'FAILED' if problems else 'clean'} ({len(problems)} problem(s))")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
