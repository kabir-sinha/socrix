"""Central configuration. Every threshold used anywhere in SOCRIX lives here (auditable, versioned)."""
from __future__ import annotations
from pathlib import Path
import os

# Working folder for data, results and the audit log: SOCRIX_HOME, else the current directory.
# Deletes (old evidence store, old submissions) are refused outside it.
ROOT = Path(os.environ.get("SOCRIX_HOME") or Path.cwd())
DATA = ROOT / "data"
SUBMISSIONS = DATA / "submissions"
# Reference data (ATT&CK): the working folder's copy, else the copy shipped next to the package source.
REFERENCE = DATA / "reference" if (DATA / "reference").is_dir() else Path(__file__).resolve().parent.parent / "data" / "reference"
DB_PATH = DATA / "socrix.duckdb"
RESULTS = DATA / "results.json"
AUDIT_LOG = DATA / "audit_log.jsonl"
ATTACK_REF = REFERENCE / "attack_ref_v20_1.json"

# Pseudonymisation key. The built-in value serves the synthetic demonstration only; intake refuses
# any submission not marked synthetic while it is in use. Supply SOCRIX_PSEUDONYM_KEY from outside the repository.
DEMO_PSEUDONYM_KEY = b"demo-key-change-me"
PSEUDONYM_KEY = os.environ.get("SOCRIX_PSEUDONYM_KEY", "").encode() or DEMO_PSEUDONYM_KEY

# Optional keys, both read from the environment and never stored with the code.
AUDIT_KEY = os.environ.get("SOCRIX_AUDIT_KEY", "").encode() or None     # HMAC-seals the audit chain
SAMPLE_KEY = os.environ.get("SOCRIX_SAMPLE_KEY", "").encode() or None   # per-run review-pack sampling seed

# The API answers only to these host names (loopback); anything else gets 400 bad_host.
ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")

from . import __version__ as ENGINE_VERSION   # one version: socrix/__init__.py
CATALOGUE_VERSION = "2026.12"

# ---- statistics ---------------------------------------------------------------
WILSON_Z = 1.96                 # 95% Wilson interval
MODZ_OUTLIER = 3.5              # NIST/Iglewicz-Hoaglin modified z threshold -> concern 50
MODZ_CAP = 7.0                  # modified z at which concern saturates to 100
FINDING_THRESHOLD = 50.0        # concern >= this becomes a finding
POWER_MEAN_P = 3.0              # aggregation exponent (limits compensability)
MIN_PEERS = 5                   # below this, fall back to sector-wide / own history
SILENT_CHANCE = 0.01            # silent-asset flag only if P(>= k silent | peer silent rate) < 1%
SILENT_WINSOR = 2               # cap each peer-period silent count when pooling the baseline
EXPECTED_TACTIC_SHARE = 0.70    # tactic "expected" if seen by >= 70% of comparable peers
NOTE_SIMILARITY = 0.90          # TF-IDF cosine for near-identical notes
REPEAT_MIN = 3                  # repeat alerts on same asset+technique per period
UNCERTAINTY_DRAWS = 2000        # Dirichlet weight draws for rank stability
REVIEW_GROUP_P = 0.30           # review group: entities whose P(top 3) reaches this level
TARGETED_SHARE = 0.80           # review pack: 80% targeted / 20% random control
RANDOM_SEED = 26157

# EG-03 policy tolerance: flag if Wilson LB of "critical TP not escalated" exceeds this
ESCALATION_TOLERANCE = 0.10
# NS-08 policy tolerance: flag if Wilson LB of rejected-row share exceeds this
DATA_QUALITY_TOLERANCE = 0.05

# NS-08 completeness rule: concern when an expected entity-period holds no usable alert row
NO_SUBMISSION_CONCERN = 100.0

# Every setting above that can change a score. The data stamp carries a hash of their values (keys are never included).
SCORING_SETTINGS = ("WILSON_Z", "MODZ_OUTLIER", "MODZ_CAP", "FINDING_THRESHOLD", "POWER_MEAN_P", "MIN_PEERS", "SILENT_CHANCE",
                    "SILENT_WINSOR", "EXPECTED_TACTIC_SHARE", "NOTE_SIMILARITY", "REPEAT_MIN", "UNCERTAINTY_DRAWS",
                    "REVIEW_GROUP_P", "TARGETED_SHARE", "RANDOM_SEED", "ESCALATION_TOLERANCE", "DATA_QUALITY_TOLERANCE",
                    "NO_SUBMISSION_CONCERN", "CAPABILITY_AREAS")

CAPABILITY_AREAS = [
    "Threat Detection", "Investigation", "Escalation", "Incident Response",
    "Security Operations", "Governance and Oversight", "Operational Discipline", "Cyber Resilience",
]
