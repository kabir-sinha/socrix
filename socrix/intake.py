"""B1 Intake & validation + B2 canonical evidence store (DuckDB).

For every submission file: SHA-256 receipt -> dialect mapping -> validation -> reject log
(nothing silently dropped) -> keyed pseudonymisation of people -> note redaction -> entity-scoped IDs
-> load with lineage columns.
"""
from __future__ import annotations
import hashlib, hmac, json, os, re, tempfile, time
from datetime import datetime, timezone
from pathlib import Path
import duckdb
import pandas as pd
from . import config as C
from . import schema as S
from .audit import audit
from .files import atomic_replace, check_replace


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pseudonym(entity: str, value) -> str | None:
    """Keyed HMAC-SHA256: stable within a CSE, unlinkable across CSEs, irreversible without the key."""
    if value is None or (isinstance(value, float) and pd.isna(value)) or value == "":
        return None
    return "p_" + hmac.new(C.PSEUDONYM_KEY, f"{entity}:{value}".encode(), hashlib.sha256).hexdigest()[:12]


def qualify(entity: str, value) -> str:
    """Entity-scoped ID: kept as submitted when it already starts with "<entity>-", else "<entity>:<id>".
    IDs from two CSEs can then never meet; any remaining clash is rejected as a duplicate."""
    v = str(value)
    return v if v.startswith(f"{entity}-") else f"{entity}:{v}"


_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_DOMAIN_USER = re.compile(r"(?<![\w\\])[A-Za-z][\w.-]*\\[\w.$-]+")
# "user: x" / "login=x" take any token; "admin x" (space only) takes tokens that look like IDs (digit or . _ $ -),
# so ordinary prose such as "user confirmed" is left alone.
_LABELLED_USER = re.compile(r"(?i)\b(user(?:name)?|account|login|admin)(\s*[:=]\s*)(?!\[)([\w.$-]+)")
_SPACED_USER = re.compile(r"(?i)\b(user(?:name)?|account|login|admin)(\s+)(?!\[)([A-Za-z]*[\d._$-][\w.$-]*)")


def redact_note(text, names=()) -> str | None:
    """Remove e-mail addresses, IPv4 addresses, DOMAIN\\user names, labelled user names ("user: x", "admin x")
    and the submission's own analyst and actor names from free-text case notes."""
    if text is None or (isinstance(text, float) and pd.isna(text)):
        return None
    t = _EMAIL.sub("[email]", str(text))
    t = _IPV4.sub("[ipv4]", t)
    t = _DOMAIN_USER.sub("[user]", t)
    for rx in (_LABELLED_USER, _SPACED_USER):
        t = rx.sub(lambda m: m.group(1) + m.group(2) + "[user]", t)
    for n in sorted({str(n) for n in names if n is not None and str(n).strip()}, key=len, reverse=True):
        t = re.sub(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", "[user]", t)
    return t


def _names(ent_dir: Path, dialect: str) -> set[str]:
    """Analyst and actor names as submitted (before pseudonymisation), used to redact notes."""
    names = set()
    if (ent_dir / "alerts.csv").exists():
        a = _map_alerts(_read(ent_dir / "alerts.csv"), dialect)
        if "analyst" in a:
            names |= set(a.analyst.dropna().astype(str))
    if (ent_dir / "workflow.csv").exists():
        w = _read(ent_dir / "workflow.csv")
        if "actor" in w:
            names |= set(w.actor.dropna().astype(str))
    return {n for n in names if n.strip()}


def _read(path: Path) -> pd.DataFrame:
    if path.suffix == ".json":
        return pd.read_json(path, orient="records", dtype=False)
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def _map_alerts(df: pd.DataFrame, dialect: str) -> pd.DataFrame:
    d = S.DIALECTS[dialect]
    if d["alerts"]:
        df = df.rename(columns=d["alerts"])
    if d.get("severity_map"):
        df["severity"] = df["severity"].astype(str).map(d["severity_map"]).fillna(df["severity"])
    if d.get("disposition_map"):
        df["disposition"] = df["disposition"].map(d["disposition_map"]).fillna(df["disposition"])
    return df


def _validate(table: str, df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return (valid_rows, rejected_rows_with_reason)."""
    df = df.copy()
    df["reject_reason"] = ""
    for col in S.REQUIRED[table]:
        if col not in df.columns:
            df[col] = None
        bad = df[col].isna() | (df[col].astype(str).str.strip().isin(["", "None", "nan", "NaT"]))
        df.loc[bad & (df.reject_reason == ""), "reject_reason"] = f"missing_{col}"
    for tcol in [c for c in df.columns if c.endswith("_ts") or c == "ts"]:
        parsed = pd.to_datetime(df[tcol].replace({"": None}), errors="coerce", utc=True, format="mixed")
        unparsable = parsed.isna() & df[tcol].notna() & (df[tcol].astype(str).str.strip() != "")
        df.loc[unparsable & (df.reject_reason == ""), "reject_reason"] = f"bad_timestamp_{tcol}"
        df[tcol] = parsed
    if table == "alerts":
        df.loc[(df.reject_reason == "") & ~df.severity.isin(S.SEVERITIES), "reject_reason"] = "invalid_severity"
        if "disposition" in df:
            disp = df.disposition.fillna("").astype(str).str.strip()
            df.loc[(df.reject_reason == "") & (disp != "") & ~disp.isin(S.DISPOSITIONS), "reject_reason"] = "invalid_disposition"
        order = df.closed_ts.notna() & df.created_ts.notna() & (df.closed_ts < df.created_ts)
        df.loc[order & (df.reject_reason == ""), "reject_reason"] = "closed_before_created"
        dup = df.alert_id.duplicated(keep="first")
        df.loc[dup & (df.reject_reason == ""), "reject_reason"] = "duplicate_alert_id"
    if table == "workflow":
        df.loc[(df.reject_reason == "") & ~df.action.isin(S.ACTIONS), "reject_reason"] = "invalid_action"
    rejected = df[df.reject_reason != ""].copy()
    valid = df[df.reject_reason == ""].drop(columns="reject_reason")
    return valid, rejected


SYNTHETIC_MARK = "simsoc-synthetic"


class IntakeRefused(Exception):
    """Raised before anything is loaded or deleted. `code` is a fixed reason code."""
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _check_key(sub_dir: Path) -> None:
    """The built-in demonstration key may pseudonymise only synthetic submissions."""
    if C.PSEUDONYM_KEY != C.DEMO_PSEUDONYM_KEY:
        return
    for prof in sorted(sub_dir.glob("*/*/profile.json")):
        try:
            mark = json.loads(prof.read_text()).get("dataset")
        except (ValueError, AttributeError):
            mark = None
        if mark != SYNTHETIC_MARK:
            audit("ingest_refused", dict(code="demo_key_with_non_synthetic_data"))
            raise IntakeRefused("demo_key_with_non_synthetic_data",
                                "Submissions not marked synthetic need SOCRIX_PSEUDONYM_KEY set to a private key.")


STALE_SECONDS = 24 * 3600


def _staging_file(db_path: Path) -> Path:
    """A new file name next to the store. Leftovers of runs that were killed over a day ago are removed."""
    pattern = dict(prefix=f".{db_path.name}.", suffix=".building")
    for old in db_path.parent.glob(f"{pattern['prefix']}*{pattern['suffix']}*"):
        if time.time() - old.stat().st_mtime > STALE_SECONDS:
            old.unlink(missing_ok=True)
    fd, name = tempfile.mkstemp(dir=db_path.parent, **pattern)
    os.close(fd)
    Path(name).unlink()                               # DuckDB creates the file itself
    return Path(name)


def _check_store(con) -> None:
    """Every submitted row is either loaded or in the reject log, table by table. Anything else stops the ingest."""
    for table, fname in S.FILES.items():
        submitted = con.execute("SELECT coalesce(sum(rows), 0) FROM receipts WHERE file = ?", [fname]).fetchone()[0]
        loaded = con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        rejected = con.execute("SELECT count(*) FROM rejects WHERE file = ?", [fname]).fetchone()[0]
        if submitted != loaded + rejected:
            raise IntakeRefused("store_check_failed", f"{fname}: submitted rows do not equal loaded plus rejected rows.")


def ingest(sub_dir: Path = C.SUBMISSIONS, db_path: Path = C.DB_PATH) -> dict:
    """Build the store in a temporary file, check it, then replace the old store in one step. If anything
    fails or is interrupted before that, the previous store stays as it was."""
    _check_key(sub_dir)
    check_replace(db_path)
    staging = _staging_file(db_path)
    con = duckdb.connect(str(staging))
    try:
        con.execute("SET TimeZone='UTC'")
        summary = _load(con, sub_dir)
        _check_store(con)
        con.close()
        Path(f"{db_path}.wal").unlink(missing_ok=True)    # the old store's write-ahead log must not meet the new file
        atomic_replace(staging, db_path)
    finally:
        con.close()
        for left in (staging, Path(f"{staging}.wal")):
            left.unlink(missing_ok=True)
    audit("ingest", summary)
    return summary


def _load(con, sub_dir: Path) -> dict:
    """Read, validate and write every submission into the open store. Returns the row counts."""
    frames = {t: [] for t in S.CANONICAL}
    receipts, rejects, profiles = [], [], []
    for period_dir in sorted(p for p in sub_dir.iterdir() if p.is_dir()):
        period = period_dir.name
        for ent_dir in sorted(p for p in period_dir.iterdir() if p.is_dir()):
            profile = json.loads((ent_dir / "profile.json").read_text())
            entity = profile["entity_id"]
            submission_id = f"{entity}:{period}"
            profiles.append(dict(profile, period=period))
            received = lambda fname, rows: dict(submission_id=submission_id, entity_id=entity, period=period, file=fname,
                                                sha256=sha256(ent_dir / fname), rows=rows,
                                                received_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
            receipts.append(received("profile.json", 1))       # sector and size pick the peers, so the profile is a scoring input
            names = _names(ent_dir, profile.get("dialect", "canonical"))
            for table, fname in S.FILES.items():
                path = ent_dir / fname
                if not path.exists():
                    continue
                df = _read(path)
                receipts.append(received(fname, len(df)))
                if table == "alerts":
                    df = _map_alerts(df, profile.get("dialect", "canonical"))
                df["source_row"] = range(1, len(df) + 1)
                valid, rej = _validate(table, df)
                for r in rej.itertuples():
                    rejects.append(dict(submission_id=submission_id, entity_id=entity, period=period, file=fname,
                                        source_row=int(r.source_row), reason=r.reject_reason))
                valid = valid.assign(entity_id=entity, period=period, submission_id=submission_id, source_file=fname)
                for col in ("alert_id", "case_id"):
                    if col in valid.columns:
                        valid[col] = [qualify(entity, v) for v in valid[col]]
                if table == "alerts":
                    valid["analyst"] = [pseudonym(entity, v) for v in valid.analyst]
                if table == "workflow":
                    valid["actor"] = [pseudonym(entity, v) for v in valid.actor]
                if table == "cases" and "note" in valid.columns:
                    valid["note"] = [redact_note(v, names) for v in valid.note]
                frames[table].append(valid)
    def drop_dups(df, col, reason, fname):
        """IDs must be unique across the whole store: later duplicates go to the reject log."""
        dup = df[col].duplicated(keep="first")
        for r in df[dup].itertuples():
            rejects.append(dict(submission_id=r.submission_id, entity_id=r.entity_id, period=r.period, file=fname,
                                source_row=int(r.source_row), reason=reason))
        return df[~dup].reset_index(drop=True)

    for t, fr in frames.items():
        # a table with no file anywhere still gets its lineage columns (the integrity checks below read them)
        lineage = [c for c in ("entity_id", "period", "submission_id", "source_file", "source_row") if c not in S.CANONICAL[t]]
        df = pd.concat(fr, ignore_index=True) if fr else pd.DataFrame(columns=S.CANONICAL[t] + lineage)
        if t == "alerts" and len(df):
            df = drop_dups(df, "alert_id", "duplicate_alert_id", "alerts.csv")
        if t == "cases" and len(df):
            df = drop_dups(df, "case_id", "duplicate_case_id", "cases.json")
            df = drop_dups(df, "alert_id", "duplicate_case_for_alert", "cases.json")
        for c in [c for c in df.columns if c.endswith("_ts") or c == "ts"]:
            df[c] = pd.to_datetime(df[c], utc=True)
        con.register("tmp", df)
        con.execute(f"CREATE TABLE {t} AS SELECT * FROM tmp")
        con.unregister("tmp")
    meta_cols = {"receipts": ["submission_id", "entity_id", "period", "file", "sha256", "rows", "received_at"],
                 "rejects": ["submission_id", "entity_id", "period", "file", "source_row", "reason"],
                 "profiles": ["entity_id", "sector", "size_band", "dialect", "period"]}
    for name, rows in (("receipts", receipts), ("rejects", rejects), ("profiles", profiles)):
        # explicit columns: a perfectly clean submission has zero rejects and must still load
        df = pd.DataFrame(rows, columns=None if rows else meta_cols[name])
        if name == "rejects":
            df = df.astype({"submission_id": str, "entity_id": str, "period": str, "file": str, "reason": str}).astype({"source_row": "int64"})
        con.register("tmp", df); con.execute(f"CREATE TABLE {name} AS SELECT * FROM tmp"); con.unregister("tmp")
    # Referential integrity: cases must point at a valid alert; workflow/escalations at a valid case.
    for child, key, parent, pkey, fname in (("cases", "alert_id", "alerts", "alert_id", "cases.json"),
                                            ("workflow", "case_id", "cases", "case_id", "workflow.csv"),
                                            ("escalations", "case_id", "cases", "case_id", "escalations.csv")):
        con.execute(f"""INSERT INTO rejects SELECT submission_id, entity_id, period, '{fname}', source_row,
                        'orphan_{key}' FROM {child} c WHERE NOT EXISTS
                        (SELECT 1 FROM {parent} p WHERE p.{pkey} = c.{key})""")
        con.execute(f"DELETE FROM {child} c WHERE NOT EXISTS (SELECT 1 FROM {parent} p WHERE p.{pkey} = c.{key})")
    return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in list(S.CANONICAL) + ["receipts", "rejects"]}
