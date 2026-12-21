"""Dashboard audit in a real browser: axe-core (WCAG 2.2 A/AA and best practice), page and console errors,
horizontal overflow, and a keyboard-only pass. Every view, light and dark, at 1300 px and 390 px.
Needs: pip install playwright; npm i axe-core; a running `socrix serve` on the demonstration data.
Usage: python scripts/ui_audit.py node_modules/axe-core/axe.min.js
       python scripts/ui_audit.py --xss      (own server and temporary folder: markup in submitted fields must stay text)"""
import json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("SOCRIX_URL", "http://127.0.0.1:8157/")
ROUTES = ["#/", "#/entities", "#/entities?sector=BFSI&f=1", "#/indicators", "#/review-packs/PWR-03", "#/audit", "#/validation",
          "#/method", "#/about", "#/privacy", "#/e/PWR-03", "#/e/PWR-01", "#/e/BFS-06", "#/e/PWR-03/i/EG-01", "#/e/BFS-05/i/EG-02",
          "#/e/BFS-06/i/EG-03", "#/e/PWR-05/i/NS-01", "#/e/BFS-04/i/NS-02", "#/e/PWR-02/i/NS-08", "#/e/BFS-08/i/WL-01",
          "#/case/PWR-03-2026-08-AL00011", "#/e/UNKNOWN"]
AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"]
AXE_RUN = """async (tags) => (await axe.run(document, {runOnly: tags})).violations.map((v) =>
  `${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0].target.join(' ')} ${(v.nodes[0].failureSummary || '').slice(0, 160)}`)"""


def goto_ready(pg, route, base=BASE):
    """Navigate, then wait until the app marks <html data-ready="#route"> and the first block has rendered."""
    pg.goto(base + route)
    pg.wait_for_function("r => document.documentElement.dataset.ready === r", arg=route)
    pg.wait_for_selector("#band h1", state="visible")
    pg.wait_for_selector("#app .card, #app .notice", state="visible")
    pg.wait_for_function("() => !document.querySelector('#app .sk')")          # late blocks (evidence, review pack) are in


def audit_views(browser, axe: str) -> dict:
    out = dict(checks=0, errors=[], overflow=[], axe=[])
    for scheme in ("light", "dark"):
        for width, height in ((1300, 900), (390, 844)):
            pg = browser.new_page(viewport={"width": width, "height": height}, color_scheme=scheme)
            pg.on("pageerror", lambda e: out["errors"].append(str(e)))
            pg.on("console", lambda m: m.type == "error" and "404" not in m.text and out["errors"].append(m.text))
            for r in ROUTES:
                goto_ready(pg, r)
                if pg.evaluate("document.documentElement.scrollWidth") > width + 1:
                    out["overflow"].append((scheme, width, r))
                pg.evaluate(axe)
                out["axe"] += [(scheme, width, r, v) for v in pg.evaluate(AXE_RUN, AXE_TAGS)]
                out["checks"] += 1
            pg.close()
    return out


def tab_to(pg, selector: str, limit: int = 80) -> bool:
    """Press Tab until the focused element matches; it must also show a focus ring."""
    for _ in range(limit):
        pg.keyboard.press("Tab")
        if pg.evaluate("s => document.activeElement.matches(s)", selector):
            return pg.evaluate("() => { const e = document.activeElement, on = (x) => { const c = getComputedStyle(x);"
                               " return c.outlineStyle !== 'none' || c.boxShadow !== 'none'; };"
                               " return e.matches(':focus-visible') && (on(e) || (e.cells && on(e.cells[0]))); }")    # rows draw it on their cells
    return False


def keyboard_pass(browser) -> dict:
    """No mouse: skip link, every navigation entry, rows, sorting, evidence, quick search, theme, drawer on a small screen."""
    done = {}
    here = lambda r: pg.wait_for_function("r => document.documentElement.dataset.ready === r", arg=r, timeout=5000)
    pg = browser.new_page(viewport={"width": 1300, "height": 900}); goto_ready(pg, "#/")
    pg.keyboard.press("Tab")
    first = pg.evaluate("document.activeElement.classList.contains('skip')")
    pg.keyboard.press("Enter")
    done["skip link"] = first and pg.evaluate("document.activeElement.id") == "main"
    links = pg.eval_on_selector_all("#nav a", "els => els.map(e => e.getAttribute('href'))")
    reached = 0
    for href in links:
        goto_ready(pg, "#/method" if href != "#/method" else "#/about")
        pg.evaluate("() => { document.activeElement.blur(); getSelection().removeAllRanges(); }")
        if not tab_to(pg, f"#nav a[href='{href}']"):
            continue
        pg.keyboard.press("Enter")
        here(href)
        reached += pg.evaluate("h => document.querySelector(`#nav a[href='${h}']`).getAttribute('aria-current')", href) == "page"
    done["navigation entries"] = f"{reached}/{len(links)}"
    goto_ready(pg, "#/entities")
    ok = tab_to(pg, "button[data-sort='entity_id']"); pg.keyboard.press("Enter")
    done["sort a table"] = ok and pg.evaluate("document.querySelector('th[aria-sort] button').dataset.sort") == "entity_id"
    ok = tab_to(pg, "tr[data-href]"); pg.keyboard.press("Enter")
    pg.wait_for_function("() => /^#\\/e\\/[^/]+$/.test(location.hash) && document.documentElement.dataset.ready === location.hash", timeout=5000)
    done["open an entity"] = ok
    goto_ready(pg, "#/e/PWR-03")
    ok = tab_to(pg, ".fcard a"); pg.keyboard.press("Enter")
    pg.wait_for_function("() => /\\/i\\//.test(location.hash) && document.documentElement.dataset.ready === location.hash", timeout=5000)
    pg.wait_for_selector("#ev tr[data-href]")
    ok = ok and tab_to(pg, "#ev tr[data-href]"); pg.keyboard.press("Enter")
    pg.wait_for_function("() => location.hash.startsWith('#/case/') && document.documentElement.dataset.ready === location.hash", timeout=5000)
    done["finding to evidence to case"] = ok
    pg.evaluate("document.activeElement.blur()"); pg.keyboard.press("/"); pg.keyboard.type("BFS-04")
    pg.wait_for_selector("#qsList li[data-k]"); pg.keyboard.press("Enter"); here("#/e/BFS-04")
    done["quick search"] = True
    before = pg.evaluate("document.documentElement.dataset.theme || ''")
    ok = tab_to(pg, "#themeBtn"); pg.keyboard.press("Enter")
    done["theme switch"] = ok and pg.evaluate("document.documentElement.dataset.theme || ''") != before
    pg.close()
    pg = browser.new_page(viewport={"width": 390, "height": 844}); goto_ready(pg, "#/")
    ok = tab_to(pg, "#menuBtn"); pg.keyboard.press("Enter")
    ok = ok and pg.evaluate("document.querySelector('#sidebar').contains(document.activeElement)")
    pg.keyboard.press("Escape")
    done["drawer opens, closes, returns focus"] = ok and pg.evaluate("document.activeElement.id") == "menuBtn"
    pg.close()
    done["passed"] = all(v is True or (isinstance(v, str) and v.split("/")[0] == v.split("/")[1]) for v in done.values())
    return done


def xss(browser) -> dict:
    """A submission with markup in a note, a detector and an asset ID, on the server and in the report."""
    mark = "<img src=x onerror=window.__hit=1><script>window.__hit=1</script>"
    with tempfile.TemporaryDirectory(prefix="socrix_xss_") as tmp:
        home = Path(tmp).resolve()
        shutil.copytree(ROOT / "data" / "reference", home / "data" / "reference")
        env = dict(os.environ, SOCRIX_HOME=str(home), PYTHONPATH=str(ROOT))
        run = lambda *a: subprocess.run([sys.executable, "-m", "socrix.cli", *a], env=env, cwd=home, check=True, capture_output=True)
        run("generate")
        d = home / "data" / "submissions" / "2026-08" / "PWR-03"
        rows = json.loads((d / "cases.json").read_text())
        for r in rows:
            r["note"] = mark + r["note"]
        (d / "cases.json").write_text(json.dumps(rows))
        import pandas as pd
        a = pd.read_csv(d / "alerts.csv", dtype=str, keep_default_na=False)
        a["detector_id"] = mark + a.detector_id
        a["asset_id"] = mark + a.asset_id
        a.to_csv(d / "alerts.csv", index=False)
        run("ingest"); run("score"); run("bench"); run("export", "--include-notes")
        srv = subprocess.Popen([sys.executable, "-m", "socrix.cli", "serve", "--port", "8179"], env=env, cwd=home)
        try:
            time.sleep(3)
            case = f"#/case/{a.alert_id[0]}"
            pack = json.loads((home / "data" / "results.json").read_text())["entities"]["PWR-03"]["review_pack"]["items"][0]["alert_id"]
            hits, shown = 0, 0
            for base, routes in (("http://127.0.0.1:8179/", [case]), (f"file://{home}/data/socrix_report.html", [f"#/case/{pack}"])):
                pg = browser.new_page()
                for r in ["#/", "#/e/PWR-03", "#/e/PWR-03/i/EG-01", "#/review-packs/PWR-03", *routes]:
                    pg.goto("about:blank"); goto_ready(pg, r, base)
                    hits += bool(pg.evaluate("() => window.__hit === 1 || !!document.querySelector('#main img, #main script')"))
                    shown += "onerror=window.__hit" in pg.inner_text("#main")
                pg.close()
        finally:
            srv.terminate(); srv.wait()
    return dict(executed=hits, shown_as_text=shown, passed=hits == 0 and shown > 0)


def main() -> int:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        if "--xss" in sys.argv:
            report = xss(browser)
            print("XSS CHECK", json.dumps(report))
            return 0 if report["passed"] else 1
        axe = Path(sys.argv[1] if len(sys.argv) > 1 else "node_modules/axe-core/axe.min.js").read_text()
        report = audit_views(browser, axe)
        report["keyboard"] = keyboard_pass(browser)
        browser.close()
    print(json.dumps(dict(views=len(ROUTES), **report), indent=1))
    ok = not report["errors"] and not report["overflow"] and not report["axe"] and report["keyboard"]["passed"]
    print("UI AUDIT", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
