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


INLINE_SPEAKER_SPLIT_RE = re.compile(
    r"(?<!^)(?=\b(?:Agent|AI\s*Agent|VoiceBot|Bot|Representative|Rep|Advisor|Customer|User|Caller|Client|Borrower)\s*:)",
    re.IGNORECASE,
)


def normalize_speaker(raw_label: str) -> str:

    lower = re.sub(r"\s+", " ", raw_label.strip().lower())
    if lower in CUSTOMER_SPEAKERS:
        return "customer"
    return "agent"


def parse_conversation_turns(transcript: str) -> list[dict[str, Any]]:

    if not transcript or not transcript.strip():
        return []

    turns: list[dict[str, Any]] = []
    expanded_lines: list[str] = []
    for raw_line in transcript.splitlines():
        if raw_line.strip():
            expanded_lines.extend(INLINE_SPEAKER_SPLIT_RE.split(raw_line))

    for line in expanded_lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = TURN_LINE_RE.match(stripped)
        if match:
            speaker = normalize_speaker(match.group(1))
            text = match.group(2).strip()
            if text:
                turns.append({"turn_index": len(turns), "speaker": speaker, "text": text})
        else:
            if turns:
                turns[-1]["text"] = f"{turns[-1]['text']} {stripped}".strip()
            else:
                turns.append({"turn_index": 0, "speaker": "agent", "text": stripped})

    return turns


class FinancialNLPEnricher:


    def __init__(self) -> None:
        self.nlp = None
        self.matcher = None
        self.model_name = "regex-fallback"
        if SPACY_AVAILABLE and spacy is not None:
            try:
                self.nlp = spacy.load("en_core_web_sm", disable=["lemmatizer", "textcat"])
                self.model_name = "en_core_web_sm"
            except Exception:
                self.nlp = spacy.blank("en")
                self.model_name = "spacy.blank('en')"

            self.matcher = PhraseMatcher(self.nlp.vocab, attr="LOWER")
            for label, phrases in RISK_PHRASE_LEXICON.items():
                patterns = [self.nlp.make_doc(p) for p in phrases]
                self.matcher.add(label, patterns)

    def extract_signals(self, text: str) -> dict[str, Any]:

        if not text or self.nlp is None:
            return {"model": self.model_name, "entities": [], "signals": []}

        doc = self.nlp(text[:4000])
        entities = [
            {"text": ent.text, "label": ent.label_}
            for ent in getattr(doc, "ents", ())
            if ent.label_ in {"ORG", "MONEY", "PERCENT", "DATE", "PERSON", "CARDINAL"}
        ][:20]

        signals: list[dict[str, str]] = []
        if self.matcher is not None:
            seen: set[tuple[str, str]] = set()
            for match_id, start, end in self.matcher(doc):
                label = self.nlp.vocab.strings[match_id]
                span_text = doc[start:end].text
                key = (label, span_text.lower())
                if key not in seen:
                    seen.add(key)
                    signals.append({"signal": label, "phrase": span_text})

        return {
            "model": self.model_name,
            "entities": entities,
            "signals": signals,
        }
