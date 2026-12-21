"""Tests for scripts/privacy_guard.py: one or more cases per rule category, plus clean controls.

Every sample that must trip a rule is assembled at run time from pieces, so this file itself
passes the guard.
"""
from __future__ import annotations

import importlib.util
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parents[1] / "scripts" / "privacy_guard.py"
spec = importlib.util.spec_from_file_location("privacy_guard", GUARD)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

TERM = "zebra" + "term"
PHONE = "70000" + "12345"


@pytest.fixture(autouse=True)
def synthetic_terms(monkeypatch):
    monkeypatch.setattr(g, "TERMS", [re.compile(r"\b" + TERM + r"\b", re.I)])
    monkeypatch.setattr(g, "DENYLIST", ())
    monkeypatch.setattr(g, "LOCAL_IDENTITY", {})


def labels(text: str, name: str = "notes.md") -> str:
    return " | ".join(g.check_content(name, text.encode("utf-8")))


def national_id_like() -> str:
    base = "23456789012"
    for d in "0123456789":
        if g.verhoeff_ok(base + d):
            return base[:4] + " " + base[4:8] + " " + base[8:] + d
    raise AssertionError


AT = "@"
HOME = "/" + "Users/" + "someone/project"
CASES = [
    # identity
    ("mail me at x.y" + AT + "mail" + "box.com", "email address not allowed"),
    ("thanks " + AT + "some" + "body for the review", "@handle other than the owner's"),
    # device
    ("path " + HOME, "macOS home path"),
    ("path /" + "home/someone/x", "Linux home path"),
    ("path C:\\" + "Users\\someone\\x", "Windows home path"),
    ("brew at /opt/" + "homebrew/bin", "Mac-only path"),
    ("ping box-1" + ".local now", "machine or internal host name"),
    ("ping build" + ".internal now", "machine or internal host name"),
    ("user" + AT + "box ~ " + "% ls", "user@host shell prompt"),
    ("model Lap" + "top14,2 here", "device model identifier"),
    ("Serial" + " Number: C02AB" + "CD1234", "serial number"),
    ("Hardware" + " UUID: 1234ABCD-1234-1234-1234-1234567890AB", "hardware UUID"),
    ("mac 3c:22:fb:" + "12:34:56", "MAC address"),
    ("runs on mac" + "OS 15.2 today", "OS version string"),
    ("Build" + " 24C101 installed", "OS build number"),
    ("uname 6.8.0" + "-45-generic", "kernel version string"),
    # network
    ("ip 10.1" + ".2.3", "IPv4 address other than"),
    ("ip fe80::1c2b:" + "3dff:fe4a:1234", "IPv6 address other than ::1"),
    ("SSID" + ": HomeNet5G", "Wi-Fi or VPN name"),
    ("https://user:" + "pw" + AT + "example.org/x", "URL with credentials"),
    ("token gh" + "p_" + "A" * 36, "access token"),
    ("key AK" + "IA" + "ABCDEFGHIJKLMNOP", "cloud key"),
    ("eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12, "JSON web token"),
    ("api_key = '" + "k" * 20 + "'", "assigned secret"),
    ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "private key block"),
    ("ssh-" + "ed25519 " + "AAAA" + "C3NzaC1lZDI1NTE5AAAAI", "SSH or GPG public key"),
    # personal
    ("call 70000" + "12345", "phone number"),
    ("call +99 70000" + " 12345", "phone number"),
    ("call 070000" + "12345", "phone number"),
    ("call +99 20 " + "5550 0100", "phone number"),
    (lambda: "id " + national_id_like(), "national ID-shaped number"),
    ("tax id ABCP" + "D1234F", "tax ID-shaped value"),
    ("Passport" + " no: K123" + "4567", "passport-shaped value"),
    ("DOB" + ": 01/02/2003", "date of birth"),
    ("Flat 4, Sample Road, Testville 123" + "456", "postal code near an address word"),
    ("12 Sample" + " Street", "street address"),
    ("lat" + " 10." + "1234, lon 20." + "5678", "GPS coordinates"),
    ("I live" + " in a city", "personal location"),
    # time
    ("at 2026-01-01T10:00:00" + "-03" + ":00", "non-UTC timestamp"),
    ("offset UTC" + "-3 today", "non-UTC zone"),
    ("GMT" + "+5", "non-UTC zone"),
    ("TZ=Europe/" + "Somewhere", "non-UTC zone"),
    ("TZ=Etc/G" + "MT" + "-3", "non-UTC zone"),
    ("at noon " + "E" + "ST", "non-UTC zone"),
    ("at 10:00:00" + "-03" + ":00", "non-zero UTC offset"),
    ("offset" + ": +02" + ":00", "non-zero UTC offset"),
    ("shift +02" + ":00 here", "non-zero UTC offset"),
    # accounts
    ("on the Starter" + " tier", "plan or tier name"),
    ("see https://x.example.org/" + "session/abc123", "session link"),
    ("Helped" + "-by: someone", "attribution trailer"),
    ("Build-" + "Session: 1234", "session trailer"),
    # private term list
    ("a " + TERM + " here", "private term #1"),
]


@pytest.mark.parametrize("sample,expected", CASES, ids=[c[1] for c in CASES])
def test_text_rule_trips(sample, expected):
    text = sample() if callable(sample) else sample
    assert expected in labels(text)


CLEAN = [
    "Contact 222482936+kabir-sinha" + AT + "users.noreply.github.com or x" + AT + "example.org",
    "Served on http://127.0.0.1:8157 and 0.0.0.0; IPv6 loopback ::1; slice a[::2]",
    "Owner: " + AT + "kabir-sinha",
    "16 entities in two sectors; 34 of 34 found; 576 rows; version 1.0.0; ATT&CK v20.1",
    "Alert PWR-03-2026-08-AL00011 and technique T1059.001",
    "teamId: \"" + "123456" + "\"",
    "Timestamp 2026-01-01T10:00:00+00:00 and 2026-01-01T10:00:00Z",
    "Demonstration data is produced by SimSOC (seed 26157).",
    "Tests run with TZ=Canada/Newfoundland, a legacy alias name; meeting 10:00-11:00; offset +00:00",
    "<!--SOCRIX_STATIC_CSS-->",
]


@pytest.mark.parametrize("text", CLEAN)
def test_clean_text_passes(text):
    assert labels(text, "notes.html") == ""


def test_prose_only_rules_skip_code():
    assert labels("@dataclass\nclass A: pass\n", "mod.py") == ""
    assert "@handle" in labels("thanks " + AT + "some" + "body", "README.md")


def test_html_comment_blocked_in_markup():
    assert "HTML comment" in labels("<!-- " + "note -->", "page.html")


@pytest.mark.parametrize("path,expected", [
    (".DS_" + "Store", "Finder or archive metadata"),
    ("__MACOSX/a", "Finder or archive metadata"),
    ("pkg/._file", "Finder or archive metadata"),
    ("socrix/__pycache__/x.cpython-313.pyc", "compiled Python"),
    ("socrix.egg-info/PKG-INFO", "compiled Python"),
    (".pytest_cache/v/x", "cache folder"),
    ("notes.md.swp", "editor swap"),
    (".env", "environment file"),
    (".env.prod", "environment file"),
    ("login.keychain-db", "keychain, key or certificate"),
    ("server.pem", "keychain, key or certificate"),
    ("id_" + "ed25519", "keychain, key or certificate"),
    (".netrc", "credentials file"),
    ("x" + ".local", "local-only file"),
    ("data/socrix.duckdb", "database file"),
    ("data/results.json", "local data under data/"),
    ("docs/img/a.png", "image, SVG or PDF outside docs/screenshots/"),
    ("Screen" + "shot 1.png", "screenshot file name"),
    ("docs/" + TERM + ".md", "path matches private term #1"),
])
def test_path_rules(path, expected):
    assert any(expected in p for p in g.check_path(path))


@pytest.mark.parametrize("path", ["socrix/api.py", "data/reference/attack_ref_v20_1.json",
                                  "docs/screenshots/overview.webp", ".githooks/pre-push"])
def test_clean_paths(path):
    assert g.check_path(path) == []


def test_large_file_blocked():
    assert "> 1 MB" in labels("x" * (g.MAX_BYTES + 1), "big.txt")


# ---------------------------------------------------------------- image metadata
def png(*chunks: tuple[bytes, bytes]) -> bytes:
    out = g.PNG_SIGNATURE
    for kind, data in chunks:
        out += struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return out


IHDR = (b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
IDAT = (b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
IEND = (b"IEND", b"")


def webp(*chunks: tuple[bytes, bytes]) -> bytes:
    body = b"WEBP" + b"".join(k + struct.pack("<I", len(d)) + d + (b"\0" if len(d) & 1 else b"") for k, d in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def test_png_image_data_only_passes():
    assert g.metadata_problems("a.png", png(IHDR, IDAT, IEND)) == []


@pytest.mark.parametrize("chunk", [b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"iCCP", b"pHYs", b"sRGB"])
def test_png_extra_chunks_blocked(chunk):
    assert g.metadata_problems("a.png", png(IHDR, (chunk, b"k\0v"), IDAT, IEND))


def test_png_c2pa_chunk_blocked():
    probs = g.metadata_problems("a.png", png(IHDR, (b"ca" + b"BX", b"\0" * 8), IDAT, IEND))
    assert any("C2PA" in p for p in probs)


def test_webp_vp8_only_passes_and_others_fail():
    assert g.metadata_problems("a.webp", webp((b"VP8 ", b"\0" * 10))) == []
    assert g.metadata_problems("a.webp", webp((b"VP8X", b"\0" * 10), (b"VP8 ", b"\0" * 10), (b"EXIF", b"x")))
    assert g.metadata_problems("a.webp", webp((b"VP8L", b"\0" * 10)))


@pytest.mark.parametrize("raw", [b"\xff\xd8\xff\xe0" + b"\0" * 20, b"GIF89a" + b"\0" * 20, b"II*\x00" + b"\0" * 20])
def test_other_image_formats_blocked(raw):
    assert any("other than PNG or WebP" in p for p in g.metadata_problems("a.bin", raw))


def test_pdf_metadata_and_c2pa():
    assert g.metadata_problems("a.pdf", b"%PDF-1.7\n/Author (x)\n")
    assert any("C2PA" in p for p in g.metadata_problems("a.pdf", b"%PDF-1.7\n" + b"ju" + b"mb"))


def test_svg_metadata_blocked():
    assert g.metadata_problems("a.svg", b"<svg><" + b"metadata>x</metadata></svg>")


def test_zip_entries_checked():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("__MACOSX/._a", b"x")
        z.writestr("notes.txt", ("path " + HOME).encode())
    probs = " | ".join(g.metadata_problems("a.zip", buf.getvalue()))
    assert "Finder or archive metadata" in probs and "macOS home path" in probs


def test_tar_owner_names_blocked():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("a.txt")
        info.size, info.uname = 1, "someone"
        t.addfile(info, io.BytesIO(b"x"))
    assert any("owner name" in p for p in g.metadata_problems("a.tar", buf.getvalue()))


# ---------------------------------------------------------------- keyed denylist
@pytest.fixture
def repo(tmp_path, monkeypatch):
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "TZ": "UTC",
           "GIT_AUTHOR_NAME": g.OWNER_NAME, "GIT_AUTHOR_EMAIL": g.OWNER_EMAIL,
           "GIT_COMMITTER_NAME": g.OWNER_NAME, "GIT_COMMITTER_EMAIL": g.OWNER_EMAIL}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_add_value_stores_fingerprints_only(repo, monkeypatch, capsys):
    secret = "Some" + "place Lane"
    answers = iter([secret, PHONE, ""])
    monkeypatch.setattr(g.getpass, "getpass", lambda prompt="": next(answers))
    assert g.cmd_add_value(repo) == 0
    stored = (repo / g.DENYLIST_FILE).read_text()
    assert secret.lower() not in stored.lower() and PHONE not in stored
    assert all(ln.startswith(("key:", "hmac:")) for ln in stored.splitlines())
    assert oct((repo / g.DENYLIST_FILE).stat().st_mode)[-3:] == "600"
    monkeypatch.setattr(g, "DENYLIST", g.load_denylist(repo))
    assert "fingerprint match" in labels("we met at " + secret.upper())
    assert "fingerprint match" in labels("call +99-" + PHONE[:5] + "-" + PHONE[5:])
    assert "fingerprint match" in labels("call 0" + PHONE)
    assert secret not in capsys.readouterr().out


def test_migrate_replaces_plain_values(repo):
    path = repo / g.DENYLIST_FILE
    path.write_text("# comment\nplain " + "value\nre: x+y\n")
    assert g.cmd_migrate(repo) == 0
    text = path.read_text()
    assert "plain" not in text and "comment" not in text and "re: x+y" in text
    assert text.splitlines()[0].startswith("key:")


def test_unkeyed_fingerprint_rejected(repo):
    (repo / g.DENYLIST_FILE).write_text("hmac:" + "0" * 64 + "\n")
    with pytest.raises(SystemExit):
        g.load_denylist(repo)


def test_local_identity_labels(monkeypatch):
    monkeypatch.setattr(g, "LOCAL_IDENTITY", {g.fingerprint("boxname"): "local host name"})
    assert "local host name" in labels("built on boxname today")


# ---------------------------------------------------------------- commits, tags, objects
def commit(msg: str, tz: str = "UTC", **env) -> None:
    Path("f.txt").write_text(msg)
    subprocess.run(["git", "add", "f.txt"], check=True)
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "--no-verify", "-m", msg],
                   check=True, env={**os.environ, "TZ": tz, **env})


def test_commit_rules(repo, capsys):
    commit("docs: add a note")
    assert g.check_commits(["HEAD"], "t") == 0
    commit("docs: second", tz="Etc/GMT" + "+3")
    commit("docs: third", GIT_AUTHOR_NAME="Some" + "one Else")
    commit("Add something")
    commit("docs: fourth\n\nCo-" + "authored-by: A <a" + AT + "example.com>")
    assert g.check_commits(["HEAD"], "t") == 1
    out = capsys.readouterr().out
    for expected in ("offset", "author name is not the project identity", "not a Conventional Commit",
                     "attribution trailer"):
        assert expected in out


def test_tag_rules(repo):
    commit("docs: add a note")
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "tag", "-a", "v0.0.1", "-m", "v0.0.1"], check=True,
                   env={**os.environ, "TZ": "Etc/GMT" + "+3"})
    raw = subprocess.run(["git", "cat-file", "tag", "v0.0.1"], capture_output=True, text=True).stdout
    assert any("offset" in p for p in g.check_tag_object(raw))


def test_objects_scan_finds_unreachable_blob(repo, capsys):
    commit("docs: add a note")
    subprocess.run(["git", "hash-object", "-w", "--stdin"], input=("path " + HOME).encode(), check=True,
                   capture_output=True)
    assert g.cmd_objects(False) == 1
    assert "macOS home path" in capsys.readouterr().out


def test_git_dir_reports_leftovers(repo, capsys):
    commit("docs: add a note")
    subprocess.run(["git", "update-ref", "refs/original/refs/heads/main", "HEAD"], check=True)
    assert g.cmd_git_dir() == 1
    assert "rewrite leftover" in capsys.readouterr().out


def test_fails_closed_without_term_list(repo, monkeypatch):
    monkeypatch.delenv("PRIVACY_TERMS", raising=False)
    r = subprocess.run([sys.executable, str(GUARD), "files"], capture_output=True, text=True, cwd=repo)
    assert r.returncode == 2 and "not configured" in r.stdout


def test_guard_and_tests_pass_their_own_rules():
    for path in (GUARD, Path(__file__)):
        assert g.check_content(path.name, path.read_bytes()) == []


def test_objects_scan_uses_paths_for_reachable_objects(repo, capsys):
    Path("docs/screenshots").mkdir(parents=True)
    Path("docs/screenshots/a.png").write_bytes(png(IHDR, IDAT, IEND))
    Path("app.py").write_text("@" + "dataclass\nclass A:\n    pass\n")
    Path("style.css").write_text("@" + "media print { a { color: red } }\n")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "--no-verify", "-m", "docs: add files"],
                   check=True)
    assert g.cmd_objects(False) == 0, capsys.readouterr().out


def test_git_dir_checks_hook_samples_as_code(repo, capsys):
    commit("docs: add a note")
    hooks = Path(subprocess.run(["git", "rev-parse", "--absolute-git-dir"], capture_output=True, text=True).stdout.strip()) / "hooks"
    hooks.mkdir(exist_ok=True)
    shutil.rmtree(hooks.parent / "logs", ignore_errors=True)      # a fresh repository's reflog
    (hooks / "x.sample").write_text("my " + "@" + "ARGV = (1);\n")
    assert g.cmd_git_dir() == 0, capsys.readouterr().out


def test_legacy_phone_fingerprints_still_match(monkeypatch):
    """Entries made by the earlier add-value (national number, code + national, 0 + national)."""
    national, code = PHONE, "99"
    legacy = tuple(g.fingerprint(f) for f in (national, code + national, "0" + national))
    monkeypatch.setattr(g, "DENYLIST", legacy)
    for text in ("call +" + code + " " + PHONE[:5] + " " + PHONE[5:], "call 0" + PHONE, "ref " + PHONE):
        assert "fingerprint match" in labels(text), text


def test_phone_value_forms_any_country_code(monkeypatch):
    for value, text in (("+1 555" + " 010 0199", "dial 555-010-0199"), ("+999 700" + "00 12345", "dial 0" + PHONE),
                        ("0" + PHONE, "dial +99 " + PHONE)):
        monkeypatch.setattr(g, "DENYLIST", tuple(g.fingerprint(f) for f in g.value_forms(value)))
        assert "fingerprint match" in labels(text), value


# ---- verbatim licence text: exact path and SHA-256 ----
LICENCE = GUARD.parents[1] / "LICENSE"


@pytest.fixture
def licence_term(monkeypatch):
    """A term that occurs in the published licence text."""
    monkeypatch.setattr(g, "TERMS", [re.compile(r"\bLicensor\b")])
    return LICENCE.read_bytes()


def test_verbatim_licence_skips_the_term_list(licence_term):
    assert g.term_hits(licence_term.decode()) == [1]
    assert g.check_content("LICENSE", licence_term) == []


@pytest.mark.parametrize("where", ["first", "middle", "last", "appended"])
def test_licence_with_one_changed_byte_is_scanned(licence_term, where):
    raw = bytearray(licence_term)
    if where == "appended":
        raw += b"\n"
    else:
        raw[{"first": 0, "middle": len(raw) // 2, "last": -1}[where]] ^= 1
    assert any("private term #1" in p for p in g.check_content("LICENSE", bytes(raw)))


@pytest.mark.parametrize("name", ["COPYING", "docs/LICENSE", "LICENSE.md", "license", ""])
def test_licence_bytes_under_another_path_are_scanned(licence_term, name):
    assert any("private term #1" in p for p in g.check_content(name, licence_term))


def test_verbatim_licence_keeps_every_other_check(licence_term, monkeypatch):
    monkeypatch.setattr(g, "denied", lambda text: ["denylist"] if "Licensor" in text else [])
    assert any("denylist" in p for p in g.check_content("LICENSE", licence_term))
    monkeypatch.setattr(g, "denied", lambda text: [])
    extra = licence_term + ("path " + HOME).encode()
    monkeypatch.setattr(g, "VERBATIM_SHA256", {"LICENSE": g.hashlib.sha256(extra).hexdigest()})
    problems = g.check_content("LICENSE", extra)
    assert problems and all("macOS home path" in p for p in problems)


def test_licence_allow_list_in_staged_tree_and_history(repo, licence_term, capsys):
    Path("LICENSE").write_bytes(licence_term)
    subprocess.run(["git", "add", "LICENSE"], check=True)
    assert g.cmd_staged() == 0 and g.cmd_tree() == 0
    commit("docs: add the licence")
    assert g.cmd_history(False) == 0 and g.cmd_objects(False) == 0, capsys.readouterr().out
    Path("LICENSE").write_bytes(licence_term + b"\n")
    subprocess.run(["git", "add", "LICENSE"], check=True)
    assert g.cmd_staged() == 1 and g.cmd_tree() == 1
    commit("docs: change the licence")
    assert g.cmd_history(False) == 1 and g.cmd_objects(False) == 1
