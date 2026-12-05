import os
import re
import tempfile
import threading
import time
import uuid
from typing import Any, Callable

import numpy as np

from safevoice.config import ALLOWED_AUDIO_EXTENSIONS, MAX_AUDIO_BYTES, WHISPER_MODEL_NAME

try:
    import av
    from faster_whisper import WhisperModel

    FASTER_WHISPER_INSTALLED = True
except Exception:
    av = None
    WhisperModel = None
    FASTER_WHISPER_INSTALLED = False


class AudioValidationError(ValueError):
    pass


class EmptyAudioError(ValueError):
    pass


class SpeechModelUnavailableError(RuntimeError):
    pass


AGENT_CUE_RE = re.compile(
    r"\b(?:calling\s+from|this\s+is\s+\w+\s+(?:from|with)|how\s+(?:may|can)\s+i\s+(?:help|assist)|"
    r"thank\s+you\s+for\s+calling|key\s+fact\s+statement|kyc|credit\s+underwriting|"
    r"subject\s+to\s+market\s+risks|last\s+four\s+digits|registered\s+(?:mobile|email)|"
    r"encrypted\s+ivr|guaranteed\s+returns?|instant\s+approval|share\s+your\s+otp|"
    r"tell\s+me\s+your\s+(?:otp|cvv|pin)|police\s+will\s+arrest|recovery\s+agents?|"
    r"emi\s+(?:is\s+)?overdue|your\s+(?:loan|application|account)\s+is|sanction\s+letter|"
    r"foreclosure|processing\s+fee)\b",
    re.IGNORECASE,
)

CUSTOMER_CUE_RE = re.compile(
    r"\b(?:my\s+(?:loan|card|account|phone|mobile|email|otp|cvv|pin|aadhaar|pan|emi|salary|number)\s+is|"
    r"can\s+i\s+(?:get|have|know|pay)|what\s+(?:is|are)\s+the|how\s+much|will\s+this|"
    r"please\s+(?:send|give\s+me|email|call\s+me)|i\s+(?:lost|missed|want|need|received)|"
    r"it\s+ends\s+in|yes\s*,?\s*(?:it|my|sure)|no\s*,?\s*i)\b",
    re.IGNORECASE,
)


def assign_speaker_roles(raw_segments: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool, str]:

    if not raw_segments:
        return [], False, "No segments to attribute."

    assigned: list[dict[str, Any]] = []
    lexical_hits = 0
    prev_speaker = "agent"
    prev_end = 0.0

    for idx, seg in enumerate(raw_segments):
        text = (seg.get("text") or "").strip()
        start = float(seg.get("start", 0.0))
        end = float(seg.get("end", start))

        agent_score = len(AGENT_CUE_RE.findall(text))
        cust_score = len(CUSTOMER_CUE_RE.findall(text))

        if agent_score > cust_score:
            speaker = "agent"
            confidence = "high"
            lexical_hits += 1
        elif cust_score > agent_score:
            speaker = "customer"
            confidence = "high"
            lexical_hits += 1
        else:
            gap = start - prev_end if idx > 0 else 0.0
            if idx == 0:
                speaker = "agent"
            elif gap >= 0.55 or (text.endswith("?") and prev_speaker == "agent"):
                speaker = "customer" if prev_speaker == "agent" else "agent"
            else:
                speaker = prev_speaker
            confidence = "inferred"

        assigned.append(
            {
                "id": idx,
                "start": round(start, 2),
                "end": round(end, 2),
                "speaker": speaker,
                "confidence": confidence,
                "text": text,
            }
        )
        prev_speaker = speaker
        prev_end = end

    speakers_seen = {s["speaker"] for s in assigned}
    reliable = lexical_hits >= max(1, len(assigned) // 2) and len(speakers_seen) >= 1
    if len(assigned) == 1 and lexical_hits == 0:
        reliable = False

    if reliable:
        note = "Automatic speaker roles inferred from financial dialogue cues; verify or adjust any turn before auditing."
    else:
        note = "Single-channel audio has limited speaker cues. Please review and assign Agent / Customer roles manually if needed."

    return assigned, reliable, note


def format_segments_transcript(segments: list[dict[str, Any]]) -> str:

    lines: list[str] = []
    for seg in segments:
        text = (seg.get("text") or "").strip()
        if not text:
            continue
        label = "Customer" if str(seg.get("speaker", "agent")).lower() == "customer" else "Agent"
        lines.append(f"{label}: {text}")
    return "\n".join(lines)


class SpeechToTextService:


    def __init__(self, model_name: str = WHISPER_MODEL_NAME) -> None:
        self.model_name = model_name
        self._model_lock = threading.Lock()
        self._model: Any = None
        self._load_error: str | None = None

    def get_status(self) -> dict[str, Any]:
        return {
            "installed": FASTER_WHISPER_INSTALLED,
            "loaded": self._model is not None,
            "available": FASTER_WHISPER_INSTALLED and self._load_error is None,
            "model_name": self.model_name,
            "error": self._load_error,
        }

    def _get_or_load_model(self) -> Any:
        if not FASTER_WHISPER_INSTALLED or WhisperModel is None:
            self._load_error = "faster-whisper package is not installed in this environment."
            raise SpeechModelUnavailableError(self._load_error)

        if self._model is not None:
            return self._model

        with self._model_lock:
            if self._model is not None:
                return self._model
            try:
                self._model = WhisperModel(self.model_name, device="cpu", compute_type="int8")
