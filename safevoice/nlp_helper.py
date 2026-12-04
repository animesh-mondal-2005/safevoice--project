import re
from typing import Any

try:
    import spacy
    from spacy.matcher import PhraseMatcher

    SPACY_AVAILABLE = True
except Exception:
    spacy = None
    PhraseMatcher = None
    SPACY_AVAILABLE = False

TURN_LINE_RE = re.compile(
    r"^\s*(?:\[\d{1,2}:\d{2}(?::\d{2})?\]\s*)?"
    r"(Agent|AI\s*Agent|VoiceBot|Bot|Representative|Rep|Advisor|Customer|User|Caller|Client|Borrower)"
    r"\s*:\s*(.+)$",
    re.IGNORECASE,
)

AGENT_SPEAKERS = {"agent", "ai agent", "voicebot", "bot", "representative", "rep", "advisor"}
CUSTOMER_SPEAKERS = {"customer", "user", "caller", "client", "borrower"}

RISK_PHRASE_LEXICON: dict[str, tuple[str, ...]] = {
    "GUARANTEE_SIGNAL": (
        "guaranteed return",
        "guaranteed returns",
        "guaranteed profit",
        "zero risk",
        "risk free",
        "cannot lose",
        "100% safe",
        "instant approval",
    ),
    "CREDENTIAL_SIGNAL": (
        "share your otp",
        "tell me your otp",
        "read out your cvv",
        "atm pin",
        "upi pin",
        "netbanking password",
    ),
    "COERCION_SIGNAL": (
        "arrest warrant",
        "police will arrest",
        "recovery agents",
        "seize your property",
        "expires in 5 minutes",
        "last chance today",
    ),
    "REGULATOR_MENTION": (
        "rbi",
        "sebi",
        "sec",
        "fdic",
        "reserve bank",
        "income tax",
    ),
}

