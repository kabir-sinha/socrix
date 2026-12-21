"""socrix command line.

  socrix demo       generate SimSOC data -> ingest -> score -> benchmark (one command, ~30 s)
  socrix generate   write synthetic submissions (--seed)
  socrix ingest     validate + load submissions into DuckDB (receipts, rejects, lineage)
  socrix score      compute indicators, scores, findings, review packs -> data/results.json
  socrix bench      grade the last score run against the SimSOC ground truth
  socrix serve      start the offline dashboard (default http://127.0.0.1:8157)
  socrix export     write a single self-contained HTML report (no server needed)
                    --evidence DIR: Parquet snapshot of the evidence store with a SHA-256 manifest
                    --site DIR: static site for GitHub Pages (index.html report + 404.html)
  socrix verify     rerun the demo and check it: detection, false positives, independent re-implementation,
                    golden numbers, audit chains; one PASS/FAIL table (--audit: audit chain of this folder only)
"""
from __future__ import annotations
import argparse, base64, hashlib, ipaddress, json, re, sys, time
from pathlib import Path
from . import config as C
from .files import atomic_write_text


def _gen(a):
    from . import simsoc
    p = simsoc.generate(C.SUBMISSIONS, seed=a.seed)
    print(f"SimSOC submissions written to {p} (seed {a.seed})")


def _ingest(a):
    from . import intake
    try:
        s = intake.ingest(Path(a.submissions) if getattr(a, "submissions", None) else C.SUBMISSIONS, C.DB_PATH)
    except intake.IntakeRefused as err:
        print(f"Refused ({err.code}): {err}", file=sys.stderr)
        sys.exit(2)
    print("Loaded:", ", ".join(f"{k} {v:,}" for k, v in s.items()))


def _score(a):
    from . import pipeline
    t = time.time()
    r = pipeline.run(C.DB_PATH)
    ents = sorted(r["entities"].values(), key=lambda e: -(e["sai"] or 0))
    print(f"Scored {len(ents)} entities for {r['meta']['latest']} in {time.time() - t:.1f}s")
    missing = [f"{e['entity_id']} ({e['missing_reason']})" for e in ents if e["submission"] != "usable"]
    print("  Missing submissions:", "; ".join(missing) or "none")
    print(f"  Review group, P(top 3) at least {C.REVIEW_GROUP_P:.0%}:",
          ", ".join(sorted(e["entity_id"] for e in ents if e["review_group"])) or "none")
    for e in ents:
        sai = "    -" if e["sai"] is None else f"{e['sai']:5.1f}"
        rank = "-" if e["rank_min"] is None else f"{e['rank_min']}-{e['rank_max']}"
        print(f"  {e['entity_id']:<8} SAI {sai}  rank {rank}  findings: {', '.join(e['findings']) or '-'}"
              + (f"  ({e['submission']})" if e["submission"] != "usable" else ""))


def _bench(a):
    from . import benchmark
    print(benchmark.report(benchmark.run()))


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _serve(a):
    import uvicorn
    if not is_loopback(a.host):
        print(f"Warning: binding to {a.host} makes the dashboard reachable from other machines. "
              "Requests are still answered only for the host names 127.0.0.1, localhost and [::1].", file=sys.stderr)
    shown = f"[{a.host}]" if ":" in a.host else a.host
    print(f"SOCRIX dashboard: http://{shown}:{a.port}   Ctrl+C to stop")
    uvicorn.run("socrix.api:app", host=a.host, port=a.port, log_level="warning")


def _verify(a):
    if a.audit:
        from .audit import verify
        ok, n = verify()
        print(f"Audit chain {'INTACT' if ok else 'BROKEN at entry ' + str(n)} ({n} entries)")
        sys.exit(0 if ok else 1)
    from . import golden
    try:
        rows, ok = golden.run()
    except FileNotFoundError as err:
        print(f"socrix verify: {err}", file=sys.stderr)
        sys.exit(2)
    print(golden.table(rows))
    print(f"\nsocrix verify: {'PASS' if ok else 'FAIL'} ({sum(r[2] == 'PASS' for r in rows)} of {len(rows)} checks passed)")
    sys.exit(0 if ok else 1)


def embed_json(data) -> str:
    """JSON safe inside an inline <script>: every <, > and & is escaped, so no payload can close the element."""
    return (json.dumps(data, default=str, separators=(",", ":"))
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))


def _sha(body: str) -> str:
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()


def csp_meta(html: str) -> str:
    """CSP for the offline report: only the page's own inline scripts and style element (by hash), no network."""
    scripts = [_sha(b) for b in re.findall(r"<script>(.*?)</script>", html, flags=re.S)]
    styles = [_sha(b) for b in re.findall(r"<style>(.*?)</style>", html, flags=re.S)]
    policy = "; ".join(["default-src 'none'", "script-src " + " ".join(scripts), "style-src " + " ".join(styles),
                        "style-src-attr 'unsafe-inline'", "font-src data:", "img-src data:", "connect-src 'none'",
                        "base-uri 'none'", "form-action 'none'"])
    return f'<meta http-equiv="Content-Security-Policy" content="{policy}">'


def strip_notes(o):
    """Drop free-text case notes (key "note") from report data."""
    if isinstance(o, dict):
        return {k: strip_notes(v) for k, v in o.items() if k != "note"}
    if isinstance(o, list):
        return [strip_notes(v) for v in o]
    return o


def export_static(out: Path, evidence_rows: int = 25, include_notes: bool = False) -> Path:
    """Self-contained HTML report: dashboard + embedded data for every drill-down level (evidence truncated).
    Case notes are left out unless include_notes is set (they are redacted at intake either way)."""
    from . import api
    from .audit import audit
    r = api.results()
    data = {"/api/overview": api.overview(), "/api/meta": api.meta(), "/api/rejects": api.rejects(),
            "/api/audit/verify": api.audit_verify(), "/api/facts": api.facts()}
    try:
        data["/api/benchmark"] = api.benchmark()
    except Exception:
        pass
    alert_ids = set()
    for e, x in r["entities"].items():
        data[f"/api/entity/{e}"] = api.entity(e)
        data[f"/api/entity/{e}/review-pack"] = api.review_pack(e)
        data[f"/api/entity/{e}/controls"] = api.controls(e)
        alert_ids |= {it["alert_id"] for it in x["review_pack"]["items"]}
        for i in x["indicators"]:
            data[f"/api/entity/{e}/indicator/{i}"] = api.indicator(e, i)
            ev = api.evidence(e, i, None, 0, evidence_rows)  # direct call: pass plain ints
            data[f"/api/entity/{e}/indicator/{i}/evidence"] = ev
            if x["indicators"][i].get("concern") and x["indicators"][i]["concern"] >= C.FINDING_THRESHOLD:
                alert_ids |= {row["alert_id"] for row in ev["rows"] if "alert_id" in row}
    for aid in sorted(alert_ids):
        data[f"/api/case/{aid}"] = api.case(aid)
        data[f"/api/lineage/{aid}"] = api.lineage(aid)
    web = Path(__file__).parent / "web"
    html = (web / "index.html").read_text()
    html = html.replace('<link rel="stylesheet" href="static/style.css">', "")
    css = re.sub(r'url\("fonts/([\w.-]+\.woff2)"\)',   # inline the self-hosted fonts so the report stays offline
                 lambda m: 'url("data:font/woff2;base64,' + base64.b64encode((web / "fonts" / m.group(1)).read_bytes()).decode() + '")',
                 (web / "style.css").read_text())
    html = html.replace("<!--SOCRIX_STATIC_CSS-->", f"<style>{css}</style>")
    payload = embed_json(data if include_notes else strip_notes(data))
    html = html.replace("<!--SOCRIX_STATIC_DATA-->", f"<script>window.SOCRIX_DATA={payload};</script>")
    html = html.replace('<script src="static/app.js"></script>', "")
    html = html.replace("<!--SOCRIX_STATIC_JS-->", f"<script>{(web / 'app.js').read_text()}</script>")
    html = html.replace("<head>\n", "<head>\n" + csp_meta(html) + '\n<meta name="referrer" content="no-referrer">\n', 1)
    atomic_write_text(out, html, mode=0o644)            # a report is meant to be shared: world-readable
    audit("static_export", dict(file=out.name, bytes=len(html), cases=len(alert_ids), notes=include_notes))
    return out


SITE_BASE = "/socrix/"


def _not_found_page(base: str) -> str:
    """404 page for the static site: same CSP rules as the report (no script at all), links back to the report."""
    style = ("body{font:16px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;"
             "background:#0e1420;color:#e8ecf3}main{max-width:32rem;padding:2rem}a{color:#8ab4ff}")
    csp = "; ".join(["default-src 'none'", f"style-src {_sha(style)}", "img-src 'none'", "connect-src 'none'",
                     "base-uri 'none'", "form-action 'none'"])
    return ("<!doctype html>\n<html lang=\"en-GB\">\n<head>\n"
            f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
            '<meta name="referrer" content="no-referrer">\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"<title>Page not found · SOCRIX</title>\n<style>{style}</style>\n</head>\n<body>\n<main>\n"
            "<h1>Page not found</h1>\n<p>This address is not part of the SOCRIX report.</p>\n"
            f'<p><a href="{base}">Open the SOCRIX report</a></p>\n</main>\n</body>\n</html>\n')


def export_site(out: Path, base: str = SITE_BASE) -> Path:
    """Static site for GitHub Pages: the offline report as index.html (notes left out) and a 404 page that
    links back to `base`. Only these two files are written; there are no source maps or other assets."""
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise ExportRefused("The site folder must be new or empty.")
    out.mkdir(parents=True, exist_ok=True)
    export_static(out / "index.html")
    atomic_write_text(out / "404.html", _not_found_page(base), mode=0o644)
    return out


EVIDENCE_TABLES = ("profiles", "receipts", "rejects", "alerts", "cases", "workflow", "escalations", "assets",
                   "indicator_scores", "indicator_evidence")


class ExportRefused(Exception):
    code = "export_dir_not_empty"


def export_evidence(out: Path) -> Path:
    """Parquet snapshot of every evidence table (DuckDB COPY, no extra dependency), plus manifest.json and
    SHA256SUMS (checkable with `sha256sum -c`). Refuses a folder that already holds files. Audit-logged."""
    import duckdb
    from . import api
    from .audit import audit, head
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise ExportRefused("The evidence folder must be new or empty.")
    out.mkdir(parents=True, exist_ok=True)
    stamp = api.results()["meta"]["stamp"]
    con = duckdb.connect(str(C.DB_PATH), read_only=True)
    con.execute("SET TimeZone='UTC'")
    files = []
    try:
        for t in EVIDENCE_TABLES:
            target = out / f"{t}.parquet"
            con.execute(f"COPY (SELECT * FROM {t}) TO '{str(target).replace(chr(39), chr(39) * 2)}' (FORMAT parquet)")
            rows = con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            data = target.read_bytes()
            files.append(dict(file=target.name, table=t, rows=int(rows), bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
    finally:
        con.close()
    manifest = dict(format="parquet", engine=C.ENGINE_VERSION, stamp=stamp, files=files)
    atomic_write_text(out / "manifest.json", json.dumps(manifest, indent=1) + "\n")
    atomic_write_text(out / "SHA256SUMS", "".join(f"{f['sha256']}  {f['file']}\n" for f in files))
    audit("evidence_export", dict(folder=out.name, files=len(files), rows=sum(f["rows"] for f in files),
                                  manifest_sha256=hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest(),
                                  inputs_sha256=stamp["inputs_sha256"], audit_head_before=head()["head"]))
    return out


def _export(a):
    if a.site:
        try:
            d = export_site(Path(a.site))
        except ExportRefused as err:
            print(f"Refused ({err.code}): {err}", file=sys.stderr)
            sys.exit(2)
        print(f"Static site written: {d} (index.html, 404.html)")
        return
    if a.evidence:
        try:
            d = export_evidence(Path(a.evidence))
        except ExportRefused as err:
            print(f"Refused ({err.code}): {err}", file=sys.stderr)
            sys.exit(2)
        print(f"Evidence snapshot written: {d} ({len(EVIDENCE_TABLES)} Parquet files, manifest.json, SHA256SUMS)")
        return
    p = export_static(Path(a.out), include_notes=a.include_notes)
    print(f"Static report written: {p} ({p.stat().st_size / 1e6:.1f} MB) — open it in any browser, no server needed")


def _demo(a):
    _gen(a); _ingest(a); _score(a); _bench(a)
    print("\nNext: socrix serve   (or: socrix export)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="socrix", description="SOCRIX — SOC assurance analytics (built for SIH26157)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("demo", _demo), ("generate", _gen)):
        p = sub.add_parser(name); p.add_argument("--seed", type=int, default=C.RANDOM_SEED); p.set_defaults(fn=fn)
    p = sub.add_parser("ingest"); p.add_argument("--submissions", default=None); p.set_defaults(fn=_ingest)
    sub.add_parser("score").set_defaults(fn=_score)
    sub.add_parser("bench").set_defaults(fn=_bench)
    p = sub.add_parser("verify"); p.add_argument("--audit", action="store_true", help="only check this folder's audit chain")
    p.set_defaults(fn=_verify)
    p = sub.add_parser("serve"); p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=8157); p.set_defaults(fn=_serve)
    p = sub.add_parser("export"); p.add_argument("--out", default=str(C.DATA / "socrix_report.html"))
    p.add_argument("--include-notes", action="store_true", help="embed the (redacted) case notes in the report")
    p.add_argument("--evidence", metavar="DIR", default=None, help="write a Parquet snapshot of the evidence store instead")
    p.add_argument("--site", metavar="DIR", default=None, help="write the static site for GitHub Pages instead")
    p.set_defaults(fn=_export)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
