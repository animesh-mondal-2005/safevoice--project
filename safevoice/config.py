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

SEVERITY_ORDER = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

MAX_TRANSCRIPT_CHARS = 50_000
MAX_BULK_ROWS = 5_000
MAX_SIMULATION_CALLS = 250_000
DEFAULT_SIMULATION_CALLS = 100_000

WHISPER_MODEL_NAME = os.environ.get("SAFEVOICE_WHISPER_MODEL", "tiny.en")
MAX_AUDIO_BYTES = 50 * 1024 * 1024
ALLOWED_AUDIO_EXTENSIONS = {".wav", ".mp3", ".m4a", ".ogg", ".webm", ".flac", ".aac", ".mp4"}
