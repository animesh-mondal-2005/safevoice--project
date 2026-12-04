import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE_DIR, "data")
DEFAULT_DB_PATH = os.environ.get("SAFEVOICE_DB_PATH", os.path.join(BASE_DIR, "safevoice.db"))

RISK_THRESHOLDS = {
    "SAFE_MAX": 24,
    "LOW_MAX": 39,
    "MEDIUM_MAX": 64,
    "HIGH_MAX": 84,
}

SEVERITY_BASE_WEIGHTS = {
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 60,
    "CRITICAL": 85,
}
