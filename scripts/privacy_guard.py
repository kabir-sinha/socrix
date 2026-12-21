#!/usr/bin/env python3
"""Privacy guard for the SOCRIX repository (standard library only, Python 3.12+).

Commands
  files [PATH ...]           tracked files (all of them when no path is given)
  tree                       working tree: tracked and untracked files block; ignored files are
                             reported only (.venv/ and the two private lists are skipped)
  staged                     staged content (pre-commit hook)
  commit-msg FILE            one commit message (commit-msg hook)
  pre-push [REMOTE [URL]]    outgoing commits and tags (pre-push hook; refs on stdin)
  commits --to B [--from A]  a commit range (CI); --allow-bots accepts GitHub bot commits
  history                    every ref name, tag, commit and reachable blob
  objects                    every object in the store, reachable or not (cat-file --batch-all-objects)
  git-dir                    text files inside .git and rewrite leftovers (refs/original, reflogs,
                             remote-tracking refs, filter-repo data)
  text FILE ...              texts prepared for GitHub outside git (release notes, description, topics)
  add-value                  add personal values to the local denylist as keyed fingerprints
                             (prompts without echo; nothing is printed or stored in plain text)
  migrate-denylist           replace plain values in the local denylist with fingerprints, once

Built-in checks are generic shapes and contexts, by category: identity, device, network,
personal, time, accounts, metadata and files. Names of products, tools and services, and
trailer strings, are not in this file: they come from the private term list.

Private term list: .privacy-terms.local (git-ignored) or, in CI, the PRIVACY_TERMS environment
variable. One entry per line: "re: <regex>" (case-insensitive) or "cs: <regex>" (case-sensitive).
Without a term list every command except add-value and migrate-denylist fails closed (exit 2).
One exception: LICENSE skips the term list while its SHA-256 equals the pinned value of the
published Apache License 2.0 text. Every other check still applies to it.

Local denylist: .privacy-denylist.local (git-ignored, never read in CI). "#" starts a comment.
"key:<hex>" holds a random 32-byte key; "hmac:<hex>" is the HMAC-SHA256 of one normalised form of
a personal value under that key; "re: <regex>" is a case-insensitive pattern. Every text, path,
message and identity is split into candidate tokens (emails, host and dotted names, words, digit
runs, path segments and runs of 2-6 words), which are normalised, keyed, hashed and compared with
the fingerprints. Outside CI, the local user name and host names are compared the same way.

Output never contains a matched value, a fingerprint or the key.
"""
from __future__ import annotations

import argparse
import getpass
import functools
import hashlib
import hmac
import io
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

OWNER_NAME = "Kabir Sinha"
OWNER_EMAIL = "222482936+kabir-sinha@users.noreply.github.com"
HANDLE = "kabir-sinha"
UTC_OFFSET = "+0000"
ZERO_SHA = "0" * 40
GITHUB_COMMITTER = ("GitHub", "noreply@github.com")

DENYLIST_FILE = ".privacy-denylist.local"
TERMS_FILE = ".privacy-terms.local"
TERMS_ENV = "PRIVACY_TERMS"
PRIVATE_FILES = frozenset({DENYLIST_FILE, TERMS_FILE})
SKIP_DIRS = frozenset({".git", ".venv"})
# Verbatim third-party text, by exact path and SHA-256: exempt from the private term list only.
VERBATIM_SHA256 = {"LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"}

MAX_BYTES = 1_000_000
IGNORED_SCAN_BYTES = 5 * MAX_BYTES
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif", ".tif", ".tiff",
                  ".bmp", ".ico", ".svg", ".pdf"}
IMAGE_DIR = ("docs", "screenshots")
PROSE_SUFFIXES = {".md", ".txt", ".rst", ".cff", ".yml", ".yaml", ".toml", ".cfg", ".ini", ""}
MARKUP_SUFFIXES = {".html", ".htm", ".svg", ".xml", ".md"}

# ---------------------------------------------------------------- allowed spans
# Removed from a line before the rules run. Each is valid only in its own context.
ALLOWED_SPANS = (
    re.compile(r'teamId: \\?"\d{6}\\?"'),                                   # SIH team ID
    re.compile(r"(?:access by|parent|detonation of|to|by) \d{10}(?!\w)"),    # SimSOC hashes
    re.compile(r"\benrol?l?ment(?:\s+(?:no\.?|number))?\s*[:#-]?\s*[A-Z0-9/-]{6,20}", re.I),
    re.compile(r"<!--SOCRIX_[A-Z_]+-->"),                                    # export placeholders
)

# ---------------------------------------------------------------- built-in text rules
# (category, label, pattern, scope) with scope "all" or "prose" (documentation, messages and
# GitHub texts). Literals are split so this file does not trip its own rules.
def _rx(pattern: str, flags: int = re.I) -> re.Pattern[str]:
    return re.compile(pattern, flags)


HOME_MAC = "/" + "Users/"
HOME_MAC_BYTES = tuple(HOME_MAC.encode(e) for e in ("utf-8", "utf-16-le", "utf-16-be"))
ADDRESS_WORDS = (r"(?:address|road|rd\.?|street|st\.|lane|avenue|boulevard|marg|nagar|colony|sector|block|"
                 r"flat|house|apartment|apt\.?|floor|village|district|tehsil|post|p\.?o\.?|pin(?:code)?|"
                 r"post\s?code|postal\s+code|zip(?:\s?code)?)")
NON_UTC = r"(?:[+-](?!00:?00)\d{2}:?\d{2})"
IANA_AREAS = r"(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)"
ZONE_ABBREVIATIONS = "(?:%s)" % "|".join(z.upper() for z in (       # lower case here: no self-match
    "ist pkt npt bst cet cest eet eest wet msk est edt cst cdt mst mdt pst pdt akst akdt hst aest aedt "
    "acst acdt awst nzst nzdt jst kst hkt sgt pht wib sast wat brt clt").split())
PHONE_INTL_RX = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[\s.-]?\(?\d{1,4}\)?){2,5}(?![\w.])")   # E.164 shapes
NATIONAL_ID_RX = re.compile(r"(?<![\w.,/-])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\w.,/-])")   # 12 digits, Verhoeff

TEXT_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    # device
    ("device", "Linux home path", _rx(r"(?<![\w.-])/" + r"home/[a-z_][a-z0-9_-]*", 0), "all"),
    ("device", "Windows home path", _rx(r"\b[A-Z]:\\+" + r"Users\\+[^\\\s]+"), "all"),
    ("device", "Mac-only path", _rx(r"(?<![\w.-])(?:~|/)(?:opt/" + r"homebrew|App" + r"lications/|Lib"
                                     r"rary/|Vol" + r"umes/|private/var/|var/" + r"folders/)", 0), "all"),
    ("device", "machine or internal host name",
     _rx(r"(?<![\w./@-])[a-z0-9][a-z0-9-]*\.(?:local|lan|internal|intranet|corp|localdomain|home"
         r"\.arpa)(?![\w-])(?!\.\w)"), "all"),
    ("device", "user@host shell prompt",
     _rx(r"(?<![\w.+-])[a-z_][\w.-]*@[a-z0-9][\w.-]*(?::[~/]\S*|\s+~\S*)\s*[$%#>](?=\s|$)"), "all"),
    ("device", "device model identifier", _rx(r"\b[A-Z][A-Za-z]{2,14}\d{1,2},\d{1,2}\b", 0), "all"),
    ("device", "serial number", _rx(r"\bserial(?:\s*(?:no\.?|number|#))?\s*[:=#]\s*[A-Z0-9-]{6,}"), "all"),
    ("device", "hardware UUID",
     _rx(r"\b(?:hardware|platform|provisioning|device|machine)[ _-]?(?:uuid|udid|id)\W{0,4}"
         r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}"), "all"),
    ("device", "MAC address", _rx(r"(?<![\w:-])(?:[0-9a-f]{2}([:-]))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?![\w:-])"), "all"),
    ("device", "OS version string", _rx(r"\b[a-z]{1,8}OS\s+\d{1,2}(?:\.\d{1,2}){0,2}\b(?!\.\d)", 0), "all"),
    ("device", "OS build number", _rx(r"\bbuild\s+\d{2}[A-H]\d{2,4}[a-z]?\b"), "all"),
    ("device", "kernel version string",
     _rx(r"\bkernel\s+version\s+\d|\b\d\.\d{1,2}\.\d{1,3}-\d+-(?:generic|lowlatency|amd64|arm64|aws|azure|gcp)\b"), "all"),
    # network
    ("network", "Wi-Fi or VPN name",
     _rx(r"\b(?:ssid|wi-?fi(?:\s+(?:network|name))?|wlan|vpn(?:\s+(?:profile|name|server|gateway))?)\s*[:=]\s*\S+"), "all"),
    ("network", "URL with credentials", _rx(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"), "all"),
    ("network", "access token", _rx(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,}|glpat-[\w-]{20,}"
                                    r"|xox[abprs]-[\w-]{10,}|npm_[A-Za-z0-9]{36}|pypi-[\w-]{50,})", 0), "all"),
    ("network", "cloud key", _rx(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b|\bAIza[\w-]{35}\b", 0), "all"),
    ("network", "secret key", _rx(r"\b(?:sk|rk)[-_](?:live|test|proj|[a-z]{2,8})?[-_]?[A-Za-z0-9]{24,}\b", 0), "all"),
    ("network", "JSON web token", _rx(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}", 0), "all"),
    ("network", "assigned secret",
     _rx(r"\b(?:api[_-]?key|secret|token|passw(?:or)?d|pwd)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"), "all"),
    ("network", "private key block", _rx(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----", 0), "all"),
    ("network", "SSH or GPG public key",
     _rx(r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com) A{4}[0-9A-Za-z+/]{20,}"
         r"|-----BEGIN PGP PUBLIC " r"KEY BLOCK-----", 0), "all"),
    # personal
    ("personal", "phone number",
     _rx(r"(?<![\w.,/#+-])(?:(?:\+|00)91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?![\w.,/-])", 0), "all"),
    ("personal", "phone number", PHONE_INTL_RX, "all"),
    ("personal", "national ID-shaped number", NATIONAL_ID_RX, "all"),
    ("personal", "tax ID-shaped value", _rx(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", 0), "all"),
    ("personal", "passport-shaped value",
     _rx(r"\b[A-PR-WY][1-9]\d{5}[1-9]\b(?!-)|\bpassport(?:\s+(?:no\.?|number))?\s*[:#]?\s*[A-Z0-9]{6,9}\b", 0), "all"),
    ("personal", "date of birth",
     _rx(r"\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|born(?:\s+on)?)\W{0,5}(?:\d{1,4}[-/. ]\d{1,2}[-/. ]\d{1,4}"
         r"|\d{1,2}\s+[a-z]{3,9}\s+\d{4}|[a-z]{3,9}\s+\d{1,2},?\s+\d{4})"), "all"),
    ("personal", "postal code near an address word",
     _rx(ADDRESS_WORDS + r"\b[^\n]{0,60}?(?<![\w.,/-])[1-8]\d{2}\s?\d{3}(?![\w.,/-])"
         r"|(?<![\w.,/-])[1-8]\d{2}\s?\d{3}(?![\w.,/-])[^\n]{0,30}?\b" + ADDRESS_WORDS + r"\b"), "prose"),
    ("personal", "street address",
     _rx(r"\b\d{1,5}[A-Z]?,?\s+(?:[A-Z][\w.'-]*\s+){1,4}(?:Road|Rd|Street|St|Lane|Marg|Nagar|Avenue|Ave|Boulevard|Blvd|Drive|Colony)\b", 0), "prose"),
    ("personal", "GPS coordinates",
     _rx(r"\b(?:lat(?:itude)?|lon(?:gitude)?|lng|gps|coordinates?)\b\W{0,6}[-+]?\d{1,3}\.\d{3,}"
         r"|\b\d{1,3}°\s?\d{1,2}['′]\s?(?:\d{1,2}(?:\.\d+)?[\"″])?\s?[NSEW]\b"), "all"),
    ("personal", "personal location", _rx(r"\b(?:i|we)\s+(?:live|lived|reside)\s+in\b|\b(?:hometown|home\s+town|"
                                          r"residing\s+at|resident\s+of|my\s+(?:home|address|location))\b"), "prose"),
    # time
    ("time", "non-UTC timestamp", _rx(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?\s?" + NON_UTC + r"(?!\d)", 0), "all"),
    ("time", "non-UTC zone",
     _rx(r"\b(?:GMT|UTC)\s?[+-]\s?(?!0?0(?::?00)?\b)\d{1,2}(?::?\d{2})?\b"            # UTC or GMT with hours
         r"|\b" + IANA_AREAS + r"/[A-Z][A-Za-z_+-]+(?:/[A-Z][A-Za-z_]+)?"               # IANA area/location
         r"|\bEtc/GMT[+-]\d{1,2}\b"
         r"|\b" + ZONE_ABBREVIATIONS + r"\b", 0), "all"),
    ("time", "non-zero UTC offset",
     _rx(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s?[+-](?!00:?00)(?:0\d|1[0-4]):?[0-5]\d\b"           # after hh:mm:ss
         r"|\b(?:utc[_ ]?offset|offset|tz|timezone)\s*[:=]\s*[+-](?!00:?00)\d{2}:?\d{2}\b"          # labelled
         r"|(?<![\w:.+-])[+-](?!00:00)(?:0\d|1[0-4]):[0-5]\d(?![\d:])", re.I), "all"),           # standalone ±hh:mm
    # accounts
    ("accounts", "plan or tier name",
     _rx(r"\b(?:free|pro|plus|premium|team|teams|business|enterprise|max|ultra|starter|basic|paid)\s+"
         r"(?:plan|tier|subscription)\b|\b(?:plan|tier|subscription)\s*[:=]\s*\w+"), "prose"),
    ("accounts", "session link", _rx(r"https?://\S*(?:/sessions?/|[?&](?:session|sid)(?:_?id)?=)\S+"), "all"),
    ("accounts", "attribution trailer", _rx(r"^\s*[a-z][\w-]*-by\s*:\s*\S"), "prose"),
    ("accounts", "session trailer", _rx(r"^\s*[\w-]*session[\w-]*\s*:\s*\S"), "prose"),
)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV4_ALLOWED = {"127.0.0.1", "0.0.0.0"}
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
HANDLE_RE = re.compile(r"(?<![\w.@/+`-])@([a-z0-9][a-z0-9-]{0,38})\b(?![@/.]\w)", re.I)
EMAIL_DOMAIN_RE = re.compile(r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
EMAIL_LOCAL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}$")


def find_emails(text: str) -> list[str]:
    """Email addresses in ``text``, anchored on each "@" (linear time on long lines)."""
    out = []
    for m in EMAIL_DOMAIN_RE.finditer(text):
        local = EMAIL_LOCAL_RE.search(text, max(0, m.start() - 64), m.start())
        if local:
            out.append(local.group(0) + m.group(0))
    return out
ALLOWED_EMAIL_RES = (
    re.compile(r"^[\w.+-]+@example\.(?:com|org|net)$", re.I),
    re.compile(r"^\d+\+[\w-]+\[bot\]@users\.noreply\.github\.com$"),
    re.compile(r"^noreply@github\.com$"),
)
BOT_EMAIL_RE = re.compile(r"^\d+\+[\w-]+\[bot\]@users\.noreply\.github\.com$")

# ---------------------------------------------------------------- path rules
PATH_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("files", "Finder or archive metadata (.DS_Store, ._*, __MACOSX)", _rx(r"(?:^|/)(?:\.DS_Store|\._[^/]*|__MACOSX)(?:/|$)")),
    ("files", "compiled Python or package build data", _rx(r"\.py[co]$|(?:^|/)__pycache__/|\.egg-info(?:/|$)|(?:^|/)(?:build|dist)/")),
    ("files", "cache folder", _rx(r"(?:^|/)\.(?:pytest|mypy|ruff)_cache/|(?:^|/)\.(?:ipynb_checkpoints|hypothesis|tox|nox)/"
                                  r"|(?:^|/)node_modules/|(?:^|/)\.coverage$|(?:^|/)htmlcov/")),
    ("files", "editor swap or project file", _rx(r"\.sw[a-p]$|~$|(?:^|/)\.#|(?:^|/)#[^/]*#$|(?:^|/)\.(?:idea|vscode)/|\.code-workspace$")),
    ("files", "environment file (.env*)", _rx(r"(?:^|/)\.env(?:\.[^/]*)?$")),
    ("files", "keychain, key or certificate file",
     _rx(r"\.(?:keychain(?:-db)?|pem|key|p12|pfx|jks|keystore|gpg|pgp|asc|ovpn|mobileconfig)$"
         r"|(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|known_hosts|authorized_keys)$")),
    ("files", "credentials file", _rx(r"(?:^|/)(?:[._]netrc|\.pgpass|\.npmrc|\.pypirc|credentials(?:\.json)?|\.git-credentials)$")),
    ("files", "local-only file (*.local)", _rx(r"\.local(?:\.[^/]*)?$")),
    ("files", "database file", _rx(r"\.(?:duckdb|db|sqlite3?|journal|wal)$")),
    ("files", "local data under data/ (only data/reference/ is tracked)", _rx(r"^data/(?!reference/)")),
    ("files", "screenshot file name", _rx(r"(?:^|/)(?:screenshot|screen shot|cleanshot|simulator screen)[^/]*$")),
)

# ---------------------------------------------------------------- metadata
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IMAGE_CHUNKS = {"IHDR", "PLTE", "IDAT", "IEND"}
C2PA_MARKERS = (b"ca" + b"BX", b"ju" + b"mb", b"ju" + b"md", b"c2" + b"pa")   # JUMBF boxes, C2PA labels
PDF_INFO_KEYS = (b"/Author", b"/Creator", b"/Producer", b"/CreationDate", b"/ModDate", b"/Title", b"/Subject",
                 b"/Keywords")
SVG_METADATA = (b"<metadata", b"<!--", b"sodipodi:", b"inkscape:", b"rdf:RDF", b"xmlns:dc")
HTML_COMMENT_RE = re.compile(r"<!--(?!SOCRIX_[A-Z_]+-->)")
ZIP_OWNER_EXTRAS = (0x7875, 0x5855, 0x000D, 0x7855)   # Unix UID/GID and owner fields

# ---------------------------------------------------------------- commit rules
COMMIT_TYPES = ("build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "revert", "style", "test")
SUBJECT_RE = re.compile(r"^(?:%s)(?:\([a-z0-9._/-]+\))?!?: \S" % "|".join(COMMIT_TYPES))
MAX_SUBJECT = 72
REWRITE_LEFTOVERS = ("refs/original", "filter-repo", "ORIG_HEAD", "FETCH_HEAD", "logs")

TERMS: list[re.Pattern[str]] = []      # filled by load_terms() before any check runs
DENYLIST: tuple[str, ...] = ()         # filled by load_denylist()
LOCAL_IDENTITY: dict[str, str] = {}    # fingerprint -> label; filled by load_local_identity()


# ---------------------------------------------------------------- masking and git
def mask(value: str) -> str:
    return " ".join(w[:1] + "****" for w in value.split()) or "****"


def mask_email(addr: str) -> str:
    local, _, domain = addr.partition("@")
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    return f"{local[:1]}****@****.{tld or '<empty>'}"


def git(*args: str, data: bytes | None = None, binary: bool = False):
    out = subprocess.run(["git", *args], input=data, capture_output=True, check=True).stdout
    return out if binary else out.decode("utf-8", "replace")


def repo_root() -> Path:
    return Path(git("rev-parse", "--show-toplevel").strip())


def in_ci() -> bool:
    return bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))


# ---------------------------------------------------------------- private term list
def load_terms(root: Path) -> list[re.Pattern[str]]:
    """The private term list from the local file, else from the CI secret; [] if neither."""
    path = root / TERMS_FILE
    text = path.read_text("utf-8") if path.is_file() else os.environ.get(TERMS_ENV, "")
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, rx = line.partition(":")
        if kind not in ("re", "cs") or not rx.strip():
            raise SystemExit(f"privacy-guard: term list entry {n} is malformed")
        try:
            out.append(re.compile(rx.strip(), re.I if kind == "re" else 0))
        except re.error as exc:
            raise SystemExit(f"privacy-guard: term list entry {n} is not a valid regex") from exc
    return out


def term_hits(text: str) -> list[int]:
    return [i for i, rx in enumerate(TERMS, 1) if rx.search(text)]


# ---------------------------------------------------------------- keyed denylist
KEY_BYTES = 32
KEY_RE = re.compile(r"^key:\s*([0-9a-f]{64})$")
FINGERPRINT_RE = re.compile(r"^hmac:[0-9a-f]{64}$")
MAX_RUN_WORDS = 6
WORD_RE = re.compile(r"[a-z0-9]+")
DOTTED_RE = re.compile(r"(?<![a-z0-9_-])[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
DIGIT_RUN_RE = re.compile(r"\+?\d[\d\s().-]{4,}\d")
SEGMENT_SPLIT_RE = re.compile(r"[\s/\\?&=#:;,'\"()<>\[\]{}|*!]+")
PHONE_VALUE_RE = re.compile(r"^\+?[\d\s().-]+$")
_key: bytes = secrets.token_bytes(KEY_BYTES)   # replaced by the file key; never printed


def normalise(value: str) -> str:
    return " ".join(value.lower().split())


@functools.lru_cache(maxsize=1 << 20)
def fingerprint(form: str) -> str:
    return "hmac:" + hmac.new(_key, form.encode("utf-8"), hashlib.sha256).hexdigest()


def value_forms(value: str) -> set[str]:
    """Normalised forms of one value: as written and as words. A phone number also gets its digits
    with and without a leading country code (any code of 1-3 digits) and with a trunk prefix 0."""
    forms = {normalise(value), " ".join(WORD_RE.findall(value.lower()))}
    raw = value.strip()
    digits = re.sub(r"\D", "", raw)
    if PHONE_VALUE_RE.match(raw) and 7 <= len(digits) <= 15:
        forms.add(digits)
        if raw.startswith(("+", "00")):
            full = digits[2:] if raw.startswith("00") else digits
            forms.add(full)
            for cc in (1, 2, 3):
                if len(full) - cc >= 7:
                    forms |= {full[cc:], "0" + full[cc:]}
        elif digits.startswith("0"):
            forms.add(digits.lstrip("0"))
        else:
            forms.add("0" + digits)
    return {f for f in forms if f}


def candidate_forms(text: str) -> set[str]:
    lowered = text.lower()
    found = {e.lower() for e in find_emails(lowered)} | set(DOTTED_RE.findall(lowered))
    found |= {s for s in SEGMENT_SPLIT_RE.split(lowered) if s}
    for line in lowered.splitlines():
        found.add(normalise(line))
        words = WORD_RE.findall(line)
        found.update(words)
        for size in range(2, MAX_RUN_WORDS + 1):
            for start in range(len(words) - size + 1):
                found.add(" ".join(words[start:start + size]))
    for run in DIGIT_RUN_RE.findall(lowered):
        digits = re.sub(r"\D", "", run)
        found |= {digits} | {digits[-k:] for k in range(7, min(len(digits), 15) + 1)}   # every national suffix
    return found


def read_key(path: Path) -> bytes | None:
    if not path.is_file():
        return None
    found = None
    for n, raw in enumerate(path.read_text("utf-8").splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry.startswith("key:"):
            continue
        m = KEY_RE.match(entry)
        if not m:
            raise SystemExit(f"privacy-guard: {DENYLIST_FILE} line {n} is not a valid key")
        if found is not None:
            raise SystemExit(f"privacy-guard: {DENYLIST_FILE} line {n} is a second key")
        found = bytes.fromhex(m.group(1))
    return found


def parse_denylist(root: Path) -> tuple[list[str], list[str], int]:
    """(patterns, fingerprints, plain-value count). Plain values are fingerprinted in memory."""
    global _key
    path = root / DENYLIST_FILE
    if not path.is_file():
        return [], [], 0
    key = read_key(path)
    if key is not None:
        _key = key
        fingerprint.cache_clear()
    patterns, prints, plain = [], [], 0
    for n, raw in enumerate(path.read_text("utf-8").splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry or entry.startswith("key:"):
            continue
        if entry.startswith("re:"):
            try:
                re.compile(entry[3:].strip(), re.I)
            except re.error as exc:
                raise SystemExit(f"privacy-guard: {DENYLIST_FILE} line {n} is not a valid regex") from exc
            patterns.append(entry)
        elif entry.startswith("hmac:"):
            if not FINGERPRINT_RE.match(entry):
                raise SystemExit(f"privacy-guard: {DENYLIST_FILE} line {n} is not a valid fingerprint")
            if key is None:
                raise SystemExit(f"privacy-guard: {DENYLIST_FILE} has fingerprints but no key line")
            prints.append(entry)
        else:
            plain += 1
            prints.extend(fingerprint(f) for f in value_forms(entry))
    return patterns, prints, plain


def load_denylist(root: Path) -> tuple[str, ...]:
    patterns, prints, plain = parse_denylist(root)
    if plain:
        print(f"privacy-guard: {DENYLIST_FILE} holds {plain} plain value(s); run 'migrate-denylist'",
              file=sys.stderr)
    return tuple(dict.fromkeys(patterns + prints))


def denied(text: str) -> list[str]:
    """Denylist and local-identity hits in ``text``, as labels."""
    if not DENYLIST and not LOCAL_IDENTITY:
        return []
    cleaned = re.sub(re.escape(HANDLE), " ", text, flags=re.I)
    hits = []
    pats = [v for v in DENYLIST if v.startswith("re:")]
    for i, v in enumerate(pats, 1):
        if re.search(v[3:].strip(), cleaned, re.I):
            hits.append(f"local pattern #{i}")
    prints = {v for v in DENYLIST if v.startswith("hmac:")}
    if prints or LOCAL_IDENTITY:
        forms = {fingerprint(f) for f in candidate_forms(cleaned)}
        if forms & prints:
            hits.append("local denylist value (fingerprint match)")
        hits.extend(sorted({LOCAL_IDENTITY[f] for f in forms & LOCAL_IDENTITY.keys()}))
    return hits


def load_local_identity() -> dict[str, str]:
    """This machine's user name and host names, fingerprinted in memory (skipped in CI)."""
    if in_ci():
        return {}
    values = {"local user name": [getpass.getuser()], "local host name": [socket.gethostname()]}
    if sys.platform == "darwin":
        for what in ("ComputerName", "LocalHostName", "HostName"):
            r = subprocess.run(["scutil", "--get", what], capture_output=True, text=True)
            if r.returncode == 0:
                values["local host name"].append(r.stdout.strip())
    owner_words = set(WORD_RE.findall(OWNER_NAME.lower())) | {HANDLE}
    out: dict[str, str] = {}
    for label, items in values.items():
        for item in items:
            item = re.sub(r"\.local$", "", item.strip(), flags=re.I)
            if len(item) < 4 or item.lower() in owner_words:
                continue
            for form in value_forms(item) | {item.lower().replace("-", " ")}:
                if form not in owner_words and len(form) >= 4:
                    out[fingerprint(form)] = label
    return out


def write_private(path: Path, lines: list[str]) -> None:
    """Overwrites the file in place (old bytes zeroed first) and keeps mode 600."""
    data = ("\n".join(lines) + "\n").encode("utf-8")
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        size = os.fstat(fd).st_size
        os.write(fd, b"\0" * size)
        os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    path.chmod(0o600)


def cmd_migrate(root: Path) -> int:
    """Rewrites the denylist as key, patterns and fingerprints only; comments and plain values go."""
    global _key
    path = root / DENYLIST_FILE
    if not path.is_file():
        print("privacy-guard: no local denylist; nothing to migrate")
        return 0
    if read_key(path) is None:
        _key = secrets.token_bytes(KEY_BYTES)
        fingerprint.cache_clear()
    patterns, prints, plain = parse_denylist(root)
    write_private(path, ["key:" + _key.hex(), *patterns, *sorted(set(prints))])
    print(f"privacy-guard: migrated {plain} plain value(s); {len(patterns)} pattern(s) kept; "
          f"{len(set(prints))} fingerprint(s) stored")
    return 0


def cmd_add_value(root: Path) -> int:
    global _key
    path = root / DENYLIST_FILE
    if read_key(path) is None:
        if path.is_file() and path.read_text("utf-8").strip():
            raise SystemExit("privacy-guard: run 'migrate-denylist' first")
        _key = secrets.token_bytes(KEY_BYTES)
        fingerprint.cache_clear()
        write_private(path, ["key:" + _key.hex()])
    patterns, prints, plain = parse_denylist(root)
    if plain:
        raise SystemExit("privacy-guard: run 'migrate-denylist' first")
    existing, added = set(prints), 0
    print("Enter one personal value per prompt; an empty line finishes. Input is not shown.")
    while True:
        value = getpass.getpass("value: ")
        if not value.strip():
            break
        new = sorted({fingerprint(f) for f in value_forms(value)} - existing)
        if new:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write("\n".join(new) + "\n")
            existing.update(new)
            added += 1
        del value
    path.chmod(0o600)
    print(f"privacy-guard: {added} value(s) added as fingerprints")
    return 0


# ---------------------------------------------------------------- content rules
def email_ok(addr: str) -> bool:
    return addr.lower() == OWNER_EMAIL or any(r.match(addr) for r in ALLOWED_EMAIL_RES)


def verhoeff_ok(number: str) -> bool:
    d = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
         (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
         (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
         (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
    p = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
         (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
         (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = d[c][p[i % 8][int(ch)]]
    return c == 0


def _valid(label: str, match: re.Match[str]) -> bool:
    text = match.group(0)
    if match.re is PHONE_INTL_RX:
        return 8 <= len(re.sub(r"\D", "", text)) <= 15
    if match.re is NATIONAL_ID_RX:
        return verhoeff_ok(re.sub(r"\D", "", text))
    return True


def ipv6_hit(text: str) -> bool:
    for m in IPV6_RE.finditer(text):
        cand = m.group(0)
        groups = [g for g in cand.split(":") if g]
        if len(groups) < 2 or max(len(g) for g in groups) < 3:
            continue
        try:
            ip = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified):
            return True
    return False


def check_line(name: str, lineno: int, line: str, prose: bool, terms: bool = True) -> list[str]:
    where = f"line {lineno}"
    for rx in ALLOWED_SPANS:
        line = rx.sub(" ", line)
    out = []
    if HOME_MAC in line:
        out.append(f"{where}: device: macOS home path")
    for cat, label, rx, scope in TEXT_RULES:
        if scope == "prose" and not prose:
            continue
        if any(_valid(label, m) for m in rx.finditer(line)):
            out.append(f"{where}: {cat}: {label}")
    for m in IPV4_RE.finditer(line):
        ip = m.group(0)
        if ip not in IPV4_ALLOWED and all(int(x) <= 255 for x in ip.split(".")):
            out.append(f"{where}: network: IPv4 address other than 127.0.0.1 or 0.0.0.0")
            break
    if ipv6_hit(line):
        out.append(f"{where}: network: IPv6 address other than ::1")
    for addr in find_emails(line):
        if not email_ok(addr):
            out.append(f"{where}: identity: email address not allowed ({mask_email(addr)})")
    if prose:
        for m in HANDLE_RE.finditer(line):
            if m.group(1).lower() != HANDLE and not find_emails(line[max(0, m.start() - 64):m.end() + 64]):
                out.append(f"{where}: identity: @handle other than the owner's")
                break
    if name.endswith(tuple(MARKUP_SUFFIXES)) and HTML_COMMENT_RE.search(line):
        out.append(f"{where}: metadata: HTML comment")
    if terms:
        out += [f"{where}: private term #{i}" for i in term_hits(line)]
    out += [f"{where}: {h}" for h in denied(line)]
    return out


def png_chunks(data: bytes) -> set[str]:
    types, pos = set(), 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        types.add(data[pos + 4:pos + 8].decode("latin-1"))
        pos += 12 + length
    return types


def riff_chunks(raw: bytes) -> list[str]:
    chunks, pos = [], 12
    while pos + 8 <= len(raw):
        size = int.from_bytes(raw[pos + 4:pos + 8], "little")
        chunks.append(raw[pos:pos + 4].decode("latin-1"))
        pos += 8 + size + (size & 1)
    return chunks


def metadata_problems(name: str, raw: bytes) -> list[str]:
    """Images must carry image data only: PNG with IHDR/PLTE/IDAT/IEND, WebP with one VP8 chunk.
    Any other image format, C2PA or JUMBF data, and document metadata are reported."""
    out = []
    binary_media = raw[:8] == PNG_SIGNATURE or raw[:4] == b"RIFF" or raw[:5] == b"%PDF-" \
        or PurePosixPath(name).suffix.lower() in IMAGE_SUFFIXES or raw[:2] == b"\xff\xd8"
    container = raw[:8] == PNG_SIGNATURE or raw[:4] == b"RIFF"   # chunk lists checked below
    if binary_media and not container and any(m in raw for m in C2PA_MARKERS):
        out.append("metadata: C2PA or JUMBF provenance data")
    if raw[:8] == PNG_SIGNATURE:
        chunks = png_chunks(raw)
        if "ca" + "BX" in chunks:
            out.append("metadata: C2PA or JUMBF provenance data (caBX chunk)")
        extra = sorted(chunks - PNG_IMAGE_CHUNKS)
        if extra:
            out.append(f"metadata: PNG chunks other than image data {extra}")
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunks = riff_chunks(raw)
        if chunks != ["VP8 "]:
            out.append(f"metadata: WebP must hold one VP8 chunk only (found {chunks})")
    elif raw[:2] == b"\xff\xd8" or raw[:6] in (b"GIF87a", b"GIF89a") or raw[:4] in (b"II*\x00", b"MM\x00*") \
            or raw[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1", b"ftypavif") or raw[:2] == b"BM" \
            or raw[:4] == b"\x00\x00\x01\x00":
        out.append("metadata: image format other than PNG or WebP (JPEG, GIF, TIFF, HEIC, AVIF, BMP, ICO)")
    elif raw[:5] == b"%PDF-":
        keys = [k.decode() for k in PDF_INFO_KEYS if k in raw]
        if keys or b"<x:xmpmeta" in raw:
            out.append(f"metadata: PDF info or XMP {keys or ['XMP']}")
    if name.lower().endswith(".svg") and any(m in raw for m in SVG_METADATA):
        out.append("metadata: SVG metadata or comment")
    out += archive_problems(name, raw)
    return out


def archive_problems(name: str, raw: bytes) -> list[str]:
    members: list[tuple[str, bytes | None]] = []
    out = []
    if raw[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                for info in z.infolist():
                    extra, pos = info.extra, 0
                    while pos + 4 <= len(extra):
                        hid, size = int.from_bytes(extra[pos:pos + 2], "little"), int.from_bytes(extra[pos + 2:pos + 4], "little")
                        if hid in ZIP_OWNER_EXTRAS:
                            out.append(f"metadata: zip entry {info.filename!s:.40} has owner fields")
                            break
                        pos += 4 + size
                    members.append((info.filename, z.read(info) if info.file_size <= MAX_BYTES else None))
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
            out.append("metadata: unreadable zip archive")
    elif name.lower().endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")) or raw[257:262] == b"ustar":
        try:
            with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                for m in t.getmembers():
                    if m.uname or m.gname or m.uid or m.gid:
                        out.append(f"metadata: tar entry {m.name!s:.40} has owner name or ID")
                    if any(k.startswith(("SCHILY.xattr", "LIBARCHIVE.xattr")) for k in m.pax_headers):
                        out.append(f"metadata: tar entry {m.name!s:.40} has extended attributes")
                    f = t.extractfile(m) if m.isfile() and m.size <= MAX_BYTES else None
                    members.append((m.name, f.read() if f else None))
        except tarfile.TarError:
            out.append("metadata: unreadable tar archive")
    for mname, data in members:
        out += [f"archive entry: {p}" for p in check_path(mname)]
        if data is not None:
            out += [f"archive entry: {p}" for p in check_content(mname, data)]
    return out


def check_path(name: str) -> list[str]:
    p = PurePosixPath(name)
    out = [f"{cat}: {label}" for cat, label, rx in PATH_RULES if rx.search(name)]
    if p.suffix.lower() in IMAGE_SUFFIXES and p.parts[:2] != IMAGE_DIR:
        out.append("files: image, SVG or PDF outside docs/screenshots/")
    if HOME_MAC.strip("/") in name.split("/")[:1]:
        out.append("device: macOS home path")
    out += [f"path matches private term #{i}" for i in term_hits(name)]
    out += [f"path: {h}" for h in denied(name)]
    return out


def is_verbatim(name: str, raw: bytes) -> bool:
    """True only for a listed path whose bytes match the pinned SHA-256."""
    return name in VERBATIM_SHA256 and hashlib.sha256(raw).hexdigest() == VERBATIM_SHA256[name]


def check_content(name: str, raw: bytes, prose: bool | None = None) -> list[str]:
    out = []
    if len(raw) > MAX_BYTES:
        out.append(f"files: file is {len(raw):,} bytes (> 1 MB)")
    out += metadata_problems(name, raw)
    if any(p in raw for p in HOME_MAC_BYTES[1:]):
        out.append("device: macOS home path in UTF-16 content")
    if prose is None:
        prose = PurePosixPath(name).suffix.lower() in PROSE_SUFFIXES
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        if HOME_MAC_BYTES[0] in raw:
            out.append("device: macOS home path in binary content")
        latin = raw.decode("latin-1")
        out += [f"binary content: private term #{i}" for i in term_hits(latin)]
        out += [f"binary content: {h}" for h in denied(latin)]
        return out
    terms = not is_verbatim(name, raw)
    for n, line in enumerate(text.splitlines(), 1):
        out.extend(check_line(name, n, line, prose, terms))
    return out


# ---------------------------------------------------------------- commit and tag rules
def check_message(text: str, require_format: bool = True) -> list[str]:
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    out = []
    for i, line in enumerate(lines, 1):
        out.extend(p.replace(f"line {i}:", f"message line {i}:", 1) for p in check_line("MESSAGE", i, line, True))
    if require_format:
        subject = next((ln for ln in lines if ln.strip()), "")
        if not SUBJECT_RE.match(subject):
            out.append("subject is not a Conventional Commit (type(scope): summary)")
        if len(subject) > MAX_SUBJECT:
            out.append(f"subject is {len(subject)} characters (max {MAX_SUBJECT})")
    return out


def split_ident(ident: str) -> tuple[str, str, str]:
    m = re.match(r"^(.*) <([^>]*)> \d+ ([+-]\d{4})$", ident.strip())
    return (m.group(1), m.group(2), m.group(3)) if m else (ident, "", "")


def check_identity(role: str, name: str, email: str, offset: str, allow: set[tuple[str, str]]) -> list[str]:
    out = []
    if (name, email) not in allow:
        if email != OWNER_EMAIL and (name, email) != GITHUB_COMMITTER:
            out.append(f"identity: {role} email not allowed ({mask_email(email)})")
        if name != OWNER_NAME:
            out.append(f"identity: {role} name is not the project identity ({mask(name)})")
    if offset != UTC_OFFSET and (name, email) != GITHUB_COMMITTER:
        out.append(f"time: {role} offset {offset[:2]}*** is not {UTC_OFFSET}")
    out += [f"identity: {role} matches private term #{i}" for i in term_hits(f"{name} {email}")]
    if (name, email) != (OWNER_NAME, OWNER_EMAIL):
        out += [f"identity: {role}: {h}" for h in denied(f"{name} {email}")]
    return out


def check_commit_object(raw: str, allow_bots: bool) -> list[str]:
    header, _, message = raw.partition("\n\n")
    fields: dict[str, str] = {}
    for line in header.splitlines():
        key, _, value = line.partition(" ")
        fields.setdefault(key, value)
    an, ae, ao = split_ident(fields.get("author", ""))
    cn, ce, co = split_ident(fields.get("committer", ""))
    owner = {(OWNER_NAME, OWNER_EMAIL)}
    bot = allow_bots and bool(BOT_EMAIL_RE.match(ae))
    if bot:
        problems = [] if (cn, ce) in owner | {GITHUB_COMMITTER, (an, ae)} else [
            f"identity: committer not allowed ({mask(cn)})"]
    else:
        problems = check_identity("author", an, ae, ao, owner)
        problems += check_identity("committer", cn, ce, co, owner | ({GITHUB_COMMITTER} if allow_bots else set()))
    for extra in ("gpgsig", "gpgsig-sha256", "mergetag", "encoding"):
        if extra in fields:
            problems.append(f"identity: commit header '{extra}' is not used in this repository")
    problems += check_message(message, require_format=not bot)
    return problems


def check_tag_object(raw: str) -> list[str]:
    header, _, message = raw.partition("\n\n")
    tagger = next((ln[7:] for ln in header.splitlines() if ln.startswith("tagger ")), "")
    name, email, offset = split_ident(tagger)
    out = check_identity("tagger", name, email, offset, {(OWNER_NAME, OWNER_EMAIL)})
    if "-----BEGIN PGP SIGNATURE-----" in message or "-----BEGIN SSH SIGNATURE-----" in message:
        out.append("identity: signed tag (signatures are not used in this repository)")
    tagname = next((ln[4:] for ln in header.splitlines() if ln.startswith("tag ")), "")
    out += check_ref_name(tagname)
    out += check_message(message, require_format=False)
    return out


def check_ref_name(ref: str) -> list[str]:
    return [f"ref name matches private term #{i}" for i in term_hits(ref)] + [f"ref name: {h}" for h in denied(ref)]


def check_commits(rev_args: list[str], tag: str, allow_bots: bool = False, with_blobs: bool = True) -> int:
    shas = git("rev-list", *rev_args, "--").split()
    failed, seen = 0, set()
    for sha in shas:
        problems = check_commit_object(git("cat-file", "commit", sha), allow_bots)
        if with_blobs:
            for line in git("ls-tree", "-r", "-z", sha).split("\0"):
                if not line:
                    continue
                meta, path = line.split("\t", 1)
                _, kind, blob = meta.split()
                problems += [f"{path}: {p}" for p in check_path(path)]
                if kind == "blob" and blob not in seen:
                    seen.add(blob)
                    problems += [f"{path}: {p}" for p in check_content(path, git("cat-file", "blob", blob, binary=True))]
        for p in dict.fromkeys(problems):
            print(f"{tag}: {sha[:7]}: {p}")
            failed = 1
    print(f"{tag}: {len(shas)} commit(s), {len(seen)} blob(s) checked: {'FAILED' if failed else 'clean'}")
    return failed


# ---------------------------------------------------------------- entry points
def report(tag: str, name: str, problems: list[str]) -> int:
    for p in dict.fromkeys(problems):
        print(f"{tag}: {name}: {p}")
    return 1 if problems else 0


def cmd_files(paths: list[str]) -> int:
    names = paths or [p for p in git("ls-files", "-z").split("\0") if p]
    failed = 0
    for name in names:
        f = Path(name)
        problems = check_path(name)
        if f.is_file() and not f.is_symlink() and f.name not in PRIVATE_FILES:
            problems += check_content(name, f.read_bytes())
        failed |= report("privacy-guard", name, problems)
    print(f"privacy-guard: {len(names)} file(s) checked: {'FAILED' if failed else 'clean'}")
    return failed


def walk_ignored() -> list[str]:
    out = []
    for entry in git("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory").split("\0"):
        if not entry or entry.rstrip("/").split("/")[0] in SKIP_DIRS or entry in PRIVATE_FILES:
            continue
        if entry.endswith("/"):
            for dirpath, dirnames, filenames in os.walk(entry):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                out += [os.path.join(dirpath, fn) for fn in filenames if fn not in PRIVATE_FILES]
        else:
            out.append(entry)
    return out


def cmd_tree() -> int:
    tracked = [p for p in git("ls-files", "-z").split("\0") if p]
    untracked = [p for p in git("ls-files", "-z", "--others", "--exclude-standard").split("\0") if p]
    failed = 0
    for name in tracked + untracked:
        f = Path(name)
        problems = check_path(name)
        if f.is_file() and not f.is_symlink():
            problems += check_content(name, f.read_bytes())
        failed |= report("tree", name, problems)
    ignored = walk_ignored()
    noted: dict[str, int] = {}
    for name in ignored:
        f = Path(name)
        problems = check_path(name)
        if f.is_file() and not f.is_symlink():
            if f.stat().st_size <= IGNORED_SCAN_BYTES:
                problems += check_content(name, f.read_bytes())
            else:
                problems.append(f"files: not scanned (over {IGNORED_SCAN_BYTES // MAX_BYTES} MB)")
        for p in dict.fromkeys(problems):
            print(f"tree (ignored, report only): {name}: {p}")
            noted[name.split("/")[0]] = noted.get(name.split("/")[0], 0) + 1
    print(f"tree: {len(tracked)} tracked, {len(untracked)} untracked: {'FAILED' if failed else 'clean'}; "
          f"{len(ignored)} ignored file(s), findings by top folder: {noted or 'none'}")
    return failed


def cmd_staged() -> int:
    failed = 0
    for name in [p for p in git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR").split("\0") if p]:
        failed |= report("pre-commit", name, check_path(name) + check_content(name, git("show", f":{name}", binary=True)))
    if failed:
        print("pre-commit: blocked. Remove the personal data, then re-stage.")
    return failed


def cmd_commit_msg(path: str) -> int:
    problems = check_message(Path(path).read_text("utf-8"))
    for p in problems:
        print(f"commit-msg: {p}")
    if problems:
        print("commit-msg: blocked. Use 'type(scope): summary' and nothing personal.")
    return 1 if problems else 0


def cmd_pre_push(remote: str | None) -> int:
    failed = 0
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == ZERO_SHA:
            continue
        problems = check_ref_name(local_ref) + check_ref_name(remote_ref)
        if git("cat-file", "-t", local_sha).strip() == "tag":
            problems += check_tag_object(git("cat-file", "tag", local_sha))
        failed |= report("pre-push", local_ref, problems)
        target = git("rev-parse", f"{local_sha}^{{commit}}").strip()
        remotes = f"--remotes={remote}" if remote else "--remotes"
        rng = [target, "--not", remotes] if remote_sha == ZERO_SHA else [f"{remote_sha}..{target}"]
        failed |= check_commits(rng, "pre-push")
    if failed:
        print("pre-push: blocked.")
    return failed


def cmd_history(allow_bots: bool) -> int:
    failed = 0
    for ref in [r for r in git("for-each-ref", "--format=%(refname)").splitlines() if r]:
        problems = check_ref_name(ref)
        if ref.startswith("refs/tags/") and git("cat-file", "-t", ref).strip() == "tag":
            problems += check_tag_object(git("cat-file", "tag", ref))
        failed |= report("history", ref, problems)
    return failed | check_commits(["--all"], "history", allow_bots)


def cmd_objects(allow_bots: bool) -> int:
    """Every object in the store (loose and packed, reachable or not)."""
    paths: dict[str, str] = {}               # reachable objects: their path in some commit
    for line in git("rev-list", "--objects", "--all").splitlines():
        sha, _, path = line.partition(" ")
        if path:
            paths.setdefault(sha, path)
    proc = subprocess.Popen(["git", "cat-file", "--batch-all-objects", "--batch"], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    counts: dict[str, int] = {}
    failed = 0
    while True:
        header = proc.stdout.readline()
        if not header:
            break
        sha, kind, size = header.decode().split()
        body = proc.stdout.read(int(size))
        proc.stdout.read(1)
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "blob":
            where = paths.get(sha, "")      # unreachable blobs have no path: checked strictly
            problems = check_content(where, body, prose=True if not where else None)
        elif kind == "commit":
            problems = check_commit_object(body.decode("utf-8", "replace"), allow_bots)
        elif kind == "tag":
            problems = check_tag_object(body.decode("utf-8", "replace"))
        else:
            base, pos, problems = paths.get(sha, ""), 0, []
            while pos < len(body):
                sp, nul = body.index(b" ", pos), body.index(b"\0", pos)
                mode, name = body[pos:sp], body[sp + 1:nul].decode("utf-8", "replace")
                full = f"{base}/{name}" if base else name
                if mode == b"40000":        # sub-tree: its name only
                    problems += [f"entry name: private term #{i}" for i in term_hits(name)]
                    problems += [f"entry name: {h}" for h in denied(name)]
                else:
                    problems += [f"entry {full}: {p}" for p in check_path(full)]
                pos = nul + 21
        failed |= report("objects", f"{sha[:7]} ({kind})", problems)
    proc.wait()
    print(f"objects: {counts}: {'FAILED' if failed else 'clean'}")
    return failed


def cmd_git_dir() -> int:
    gd = Path(git("rev-parse", "--absolute-git-dir").strip())
    failed = 0
    for leftover in REWRITE_LEFTOVERS:
        p = gd / leftover
        if p.exists() and (p.is_file() or any(p.rglob("*"))):
            failed |= report("git-dir", leftover, ["rewrite leftover present (delete it)"])
    remotes = [r for r in git("for-each-ref", "--format=%(refname)", "refs/remotes").splitlines() if r]
    if remotes:
        failed |= report("git-dir", "refs/remotes", [f"{len(remotes)} remote-tracking ref(s) present"])
    for path in sorted(gd.rglob("*")):
        rel = path.relative_to(gd).as_posix()
        if not path.is_file() or rel.startswith("objects/"):
            continue
        raw = path.read_bytes()
        if rel == "index" or rel.endswith(".pack") or rel.endswith(".idx"):
            latin = raw.decode("latin-1")
            problems = [f"private term #{i}" for i in term_hits(latin)] + denied(latin)
            problems += ["device: macOS home path"] if HOME_MAC_BYTES[0] in raw else []
        else:
            problems = check_path(rel) if not rel.startswith(("hooks/", "info/")) else []
            problems += check_content(rel, raw, prose=not rel.startswith("hooks/"))
        failed |= report("git-dir", rel, problems)
    print(f"git-dir: {'FAILED' if failed else 'clean'}")
    return failed


def cmd_text(paths: list[str]) -> int:
    failed = 0
    for name in paths:
        raw = Path(name).read_bytes()
        problems = check_content(PurePosixPath(name).name, raw, prose=True)
        problems += [p for p in check_message(raw.decode("utf-8", "replace"), require_format=False)
                     if p not in problems]
        failed |= report("text", PurePosixPath(name).name, problems)
    print(f"text: {len(paths)} file(s) checked: {'FAILED' if failed else 'clean'}")
    return failed


def main(argv: list[str] | None = None) -> int:
    global DENYLIST, LOCAL_IDENTITY
    ap = argparse.ArgumentParser(prog="privacy_guard.py", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("files").add_argument("paths", nargs="*")
    sub.add_parser("tree")
    sub.add_parser("staged")
    sub.add_parser("commit-msg").add_argument("file")
    pp = sub.add_parser("pre-push")
    pp.add_argument("remote", nargs="?")
    pp.add_argument("url", nargs="?")
    c = sub.add_parser("commits")
    c.add_argument("--from", dest="from_ref", default="")
    c.add_argument("--to", dest="to_ref", required=True)
    for name in ("commits", "history", "objects"):
        (c if name == "commits" else sub.add_parser(name)).add_argument("--allow-bots", action="store_true")
    sub.add_parser("git-dir")
    sub.add_parser("text").add_argument("paths", nargs="+")
    sub.add_parser("add-value")
    sub.add_parser("migrate-denylist")
    a = ap.parse_args(argv)
    if sys.version_info < (3, 12):
        print("privacy-guard: Python 3.12 or newer is required.")
        return 2
    text_paths = [str(Path(p).resolve()) for p in getattr(a, "paths", [])] if a.cmd == "text" else []
    root = repo_root()
    os.chdir(root)
    if a.cmd == "add-value":
        return cmd_add_value(root)
    if a.cmd == "migrate-denylist":
        return cmd_migrate(root)
    TERMS[:] = load_terms(root)
    if not TERMS:
        print("privacy-guard: blocked. The private term list is not configured.")
        return 2
    DENYLIST = load_denylist(root)
    LOCAL_IDENTITY = load_local_identity()
    if a.cmd == "files":
        return cmd_files(a.paths)
    if a.cmd == "tree":
        return cmd_tree()
    if a.cmd == "staged":
        return cmd_staged()
    if a.cmd == "commit-msg":
        return cmd_commit_msg(a.file)
    if a.cmd == "pre-push":
        return cmd_pre_push(a.remote)
    if a.cmd == "commits":
        if not a.from_ref or set(a.from_ref) == {"0"}:
            rng = [a.to_ref]
        else:
            known = subprocess.run(["git", "cat-file", "-e", f"{a.from_ref}^{{commit}}"], capture_output=True).returncode == 0
            rng = [f"{a.from_ref}..{a.to_ref}"] if known else [a.to_ref]
        return check_commits(rng, "commit-check", a.allow_bots)
    if a.cmd == "history":
        return cmd_history(a.allow_bots)
    if a.cmd == "objects":
        return cmd_objects(a.allow_bots)
    if a.cmd == "git-dir":
        return cmd_git_dir()
    return cmd_text(text_paths)


if __name__ == "__main__":
    sys.exit(main())
