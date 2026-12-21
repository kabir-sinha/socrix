"""Dashboard design rules: contrast of every colour pair, system fonts, type scale, wording and numbers on screen,
inline blocks read with an HTML parser, and hyphens instead of long dashes in every tracked file."""
import re, subprocess
from pathlib import Path
import pytest
from socrix.htmlblocks import csp_hash, inline_blocks

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "socrix" / "web"
CSS, JS, INDEX = ((WEB / f).read_text() for f in ("style.css", "app.js", "index.html"))


def _tokens(block: str) -> dict:
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9A-F]{6})\b", block))


def _block(selector: str) -> str:
    return CSS.split(selector + " {", 1)[1].split("}", 1)[0]


LIGHT = _tokens(_block(":root"))
DARK = _tokens(_block(':root[data-theme="dark"]'))


def _ratio(a: str, b: str) -> float:
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


TEXT = [("text", "page"), ("text", "band"), ("muted", "page"), ("muted", "band"), ("link", "page"), ("link", "band"),
        ("on-accent", "accent"), ("t0", "c0"), ("t1", "c1"), ("t2", "c2"), ("t3", "c3"), ("t4", "c4")]
UI = [("control", "page"), ("focus", "page"), ("focus", "band"), ("accent", "page"), ("accent", "band"), ("muted", "page"),
      ("on-accent", "accent")]


# ---- colours ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name,theme", [("light", LIGHT), ("dark", DARK)])
def test_contrast_of_every_pair(name, theme):
    for fg, bg in TEXT:
        assert _ratio(theme[fg], theme[bg]) >= 4.5, (name, fg, bg)
    for fg, bg in UI:
        assert _ratio(theme[fg], theme[bg]) >= 3.0, (name, fg, bg)


def test_rules_use_only_the_tested_pairs():
    """A new colour or a new text/background pair must be added to the lists above."""
    rules = CSS.split("/* ---------- base", 1)[1].split("/* ---------- print", 1)[0]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl|color-mix", rules)
    known = set(TEXT) | {(t, b) for t, b in UI}
    for body in re.findall(r"\{([^{}]*)\}", rules):
        fg, bg = re.search(r"(?<![-\w])color:\s*var\(--([\w-]+)\)", body), re.search(r"background(?:-color)?:\s*var\(--([\w-]+)\)", body)
        if fg and bg:
            assert (fg.group(1), bg.group(1)) in known, body.strip()


def test_both_dark_blocks_and_the_planned_palette():
    media = CSS.split(':root:not([data-theme="light"]) {', 1)[1].split("}", 1)[0]
    assert _tokens(media) == DARK and set(LIGHT) == set(DARK)
    assert [LIGHT[f"c{k}"] for k in range(5)] == ["#F2F3F5", "#FBE6CF", "#F3C08A", "#D9772B", "#A35200"]
    assert [DARK[f"c{k}"] for k in range(5)] == ["#172033", "#3A2A18", "#6B4720", "#B96A26", "#F2A54A"]


# ---- type and layout ------------------------------------------------------------------------------------------------
def test_system_fonts_and_type_scale():
    assert "@font-face" not in CSS and "url(" not in CSS and not (WEB / "fonts").exists()
    assert '--sans: -apple-system, BlinkMacSystemFont, "Segoe UI Variable", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;' in CSS
    assert '--mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;' in CSS
    sizes = {int(s) for s in re.findall(r"font-size:\s*(\d+)px", CSS)} | {int(s) for s in re.findall(r"font:\s*\d+\s+(\d+)px", CSS)}
    assert sizes == {12, 13, 15, 18, 28}


def test_flat_layout_and_one_transition():
    assert "border-radius: 50%" in CSS                                    # the round information mark
    assert set(re.findall(r"border-radius:\s*([^;}]+)", CSS)) == {"var(--radius)", "50%"} and "--radius: 6px" in CSS
    assert set(re.findall(r"box-shadow:\s*([^;}]+)", CSS)) == {"inset 3px 0 0 var(--accent)", "none"}   # the marked search match
    assert "--fade: background-color 150ms, color 150ms, border-color 150ms;" in CSS
    assert set(re.findall(r"transition:\s*([^;}]+)", CSS)) == {"var(--fade)", "none !important"} and "prefers-reduced-motion" in CSS
    assert "calc(1200px + 2 * var(--gap))" in CSS


# ---- identity, titles, wording ------------------------------------------------------------------------------------------
def test_browser_title_and_favicon():
    assert "document.title = `${o.page} - ${SITE.product}`" in JS and "<title>SOCRIX</title>" in INDEX
    icon = next(l for l in INDEX.splitlines() if 'rel="icon"' in l)
    assert 'href="data:image/svg+xml,' in icon and "%230B2A4A" in icon and "%3ES%3C/text" in icon


def test_identity_is_shown_once():
    shell = JS[JS.index("function renderShell()"):JS.index("function setNav(")]
    about = JS[JS.index("async function viewAbout()"):JS.index("function viewPrivacy()")]
    for field in ("team", "teamId", "institution", "event", "psId", "psOwner", "psTitle"):
        assert JS.count(f"SITE.{field})") == 1 and f"SITE.{field})" in about, field
    assert "SITE.product" in shell and "SITE.subtitle" in shell and 'subtitle: "SOC assurance analytics"' in JS
    assert "idstrip" not in INDEX + CSS + JS and "Air-gapped" not in JS


def test_data_stamp_only_on_audit_and_lineage():
    audit = JS[JS.index("async function viewAudit()"):JS.index("/* ---------- assessment quality")]
    for part in ("inputs_sha256", "m.engine", "m.catalogue_version", "m.attack", "config_sha256"):
        assert part in audit and part not in JS.replace(audit, ""), part


def test_missing_values_and_concern_format():
    for name in ("fmtIdx", "fmtPct", "fmtInt", "fmtConcern", "fmtDate", "fmtDateTime", "rankRange"):
        line = next(l for l in JS.splitlines() if l.startswith(f"const {name} ="))
        assert '"n/a"' in line, name
    assert not re.search(r"fmtIdx\([^)]*concern", JS) and "repeating-linear-gradient" not in CSS


def test_review_pack_is_grouped_by_indicator():
    pack = JS[JS.index("function packHtml("):JS.index("function bindCsv(")]
    assert 'scope="rowgroup"' in pack and pack.count("indName(") == 1 and "Random controls:" in pack
    assert "inds[k].concern" in pack                                      # the score itself, not the CSV's rounded copy


def test_information_buttons():
    assert set(re.findall(r"^  (\w+): \[\"[^\"]+\", \"[^\"]+\", \(\) =>", JS, flags=re.M)) == {"sai", "concern", "ptop3", "wilson", "peers"}
    assert "openInfo(b, false), 600)" in JS and "setTimeout(closeInfo, 300)" in JS
    assert "position: fixed" in _block(".pop") and "width: 24px; height: 24px" in _block(".info")


def test_table_titles_are_numbered_with_a_source():
    assert "sec(`Table ${++tableN}. ${title}`" in JS and "Source: ${esc(o.src)}." in JS
    for call in re.split(r"(?=\$\{tableSec\()", JS)[1:]:
        assert "src:" in call or "builtFor" in call, call[:80]            # the project table names its origin in words


def test_visible_text_uses_words_not_operators(built):
    """The catalogue's names, units and templates, and every sentence of a score run."""
    import yaml
    texts = [str(v) for meta in yaml.safe_load((ROOT / "socrix" / "catalogue.yaml").read_text()).values() for v in meta.values()]
    for e in built["results"]["entities"].values():
        texts += [str(i.get(k) or "") for i in e["indicators"].values() for k in ("explanation", "policy_reason", "baseline")]
    assert not [t for t in texts if re.search(r"->|>=|<=", t)]


def test_no_hardware_wording():
    words = r"\b(?:lap" + r"top|desk" + r"top|smart" + r"phone|phone|work" + r"station)s?\b"
    for f in ["README.md", "SECURITY.md", "CHANGELOG.md", "socrix/web/app.js", *(f"docs/{p.name}" for p in (ROOT / "docs").glob("*.md"))]:
        assert not re.search(words, (ROOT / f).read_text(), flags=re.I), f


# ---- inline blocks ------------------------------------------------------------------------------------------------------
def test_inline_blocks_follow_the_html_parser():
    html = ('<style>a{b:"<b>"}</style><script src="x.js"></script><SCRIPT type="module">1 < 2 && "</style>"</SCRIPT >'
            "<script>\nlet s = '&amp;';\n</script>")
    assert inline_blocks(html, "script") == ['1 < 2 && "</style>"', "\nlet s = '&amp;';\n"]
    assert inline_blocks(html, "style") == ['a{b:"<b>"}']
    assert csp_hash("") == "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"


def test_no_regex_reads_script_or_style_elements():
    for f in ("socrix/api.py", "socrix/cli.py", "socrix/htmlblocks.py", "scripts/check_static_site.py", "tests/test_security.py"):
        assert not re.search(r"re\.\w+\(\s*[rf]*[\"'][^\"']*<\\?/?(?:script|style|\{tag)", (ROOT / f).read_text()), f


# ---- long dashes ----------------------------------------------------------------------------------------------------------
def test_no_long_dash_in_any_tracked_file():
    files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, capture_output=True, check=True).stdout.decode().split("\0")
    hits = []
    for f in sorted(set(files)):
        if f and f != "LICENSE" and not f.startswith("data/reference/") and (ROOT / f).is_file():
            raw = (ROOT / f).read_bytes()
            if b"\0" not in raw:
                hits += [f"{f}:{n}" for n, line in enumerate(raw.decode("utf-8").splitlines(), 1) if re.search("[\u2013\u2014]", line)]
    assert hits == []
