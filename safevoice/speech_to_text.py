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
                self._load_error = None
                return self._model
            except Exception as exc:
                self._load_error = f"Unable to load local Whisper model '{self.model_name}': {exc}"
                raise SpeechModelUnavailableError(self._load_error) from exc

    @staticmethod
    def validate_audio(filename: str, audio_bytes: bytes) -> str:

        if not audio_bytes:
            raise AudioValidationError("Uploaded audio file is empty (0 bytes).")
        if len(audio_bytes) > MAX_AUDIO_BYTES:
            mb = MAX_AUDIO_BYTES // (1024 * 1024)
            raise AudioValidationError(f"Audio file exceeds maximum size limit of {mb} MB.")

        clean_name = (filename or "recording.webm").strip()
        _, ext = os.path.splitext(clean_name.lower())
        if ext not in ALLOWED_AUDIO_EXTENSIONS:
            allowed = ", ".join(sorted(ALLOWED_AUDIO_EXTENSIONS))
            raise AudioValidationError(
                f"Unsupported audio format '{ext or 'unknown'}'. Supported formats: {allowed}."
            )
        return ext

    @staticmethod
    def _decode_audio(file_path: str) -> tuple[np.ndarray, float]:

        if av is None:
            raise SpeechModelUnavailableError("PyAV audio decoder is not installed.")
        container = None
        try:
            container = av.open(file_path, mode="r")
            if not container.streams.audio:
                raise AudioValidationError("File does not contain a valid audio stream.")
            resampler = av.AudioResampler(format="s16", layout="mono", rate=16000)
            chunks: list[np.ndarray] = []
            for frame in container.decode(audio=0):
                for rf in resampler.resample(frame):
                    chunks.append(rf.to_ndarray().reshape(-1))
            for rf in resampler.resample(None):
                chunks.append(rf.to_ndarray().reshape(-1))
            if not chunks:
                raise EmptyAudioError("Decoded audio stream contains zero samples.")
            pcm = np.concatenate(chunks).astype(np.float32) / 32768.0
            duration_sec = len(pcm) / 16000.0
            return pcm, duration_sec
        except (AudioValidationError, EmptyAudioError, SpeechModelUnavailableError):
            raise
        except Exception as exc:
            raise AudioValidationError(f"Failed to decode audio file: {exc}") from exc
        finally:
            if container is not None:
                try:
                    container.close()
                except Exception:
                    pass

    def transcribe_bytes(
        self,
        filename: str,
        audio_bytes: bytes,
        language: str = "en",
        progress_cb: Callable[[float, str, int], None] | None = None,
    ) -> dict[str, Any]:

        ext = self.validate_audio(filename, audio_bytes)

        if progress_cb:
            progress_cb(10.0, f"Loading local Whisper model ({self.model_name})...", 0)

        model = self._get_or_load_model()

        tmp_path = None
        t0 = time.perf_counter()
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                tmp.write(audio_bytes)
                tmp_path = tmp.name

            if progress_cb:
                progress_cb(22.0, "Decoding audio stream to 16kHz mono PCM...", 0)

            audio_pcm, duration = self._decode_audio(tmp_path)
            if duration < 0.05 or float(np.max(np.abs(audio_pcm))) < 1e-4:
                raise EmptyAudioError(
                    "Audio recording appears completely silent. Please check microphone levels or upload a non-silent recording."
                )

            if progress_cb:
                progress_cb(32.0, "Running local faster-whisper Speech-to-Text...", 0)

            lang_arg = language if language and language != "auto" else None
            segments_iter, info = model.transcribe(
                audio_pcm,
                language=lang_arg,
                vad_filter=True,
                beam_size=1,
            )
            duration = float(getattr(info, "duration", duration) or duration)
            raw_segments: list[dict[str, Any]] = []

            for seg in segments_iter:
                txt = (seg.text or "").strip()
                if txt:
                    raw_segments.append({"start": seg.start, "end": seg.end, "text": txt})
                    if progress_cb:
                        pct = 32.0 + (58.0 * min(1.0, seg.end / max(duration, 0.5)))
                        progress_cb(
                            round(pct, 1),
                            f"Transcribing audio ({round(seg.end, 1)}s / {round(duration, 1)}s)...",
                            len(raw_segments),
                        )


            if not raw_segments and duration > 0.05:
                segments_iter2, info2 = model.transcribe(
                    audio_pcm,
                    language=lang_arg,
                    vad_filter=False,
                    beam_size=1,
                )
                duration = float(getattr(info2, "duration", duration) or duration)
                for seg in segments_iter2:
                    txt = (seg.text or "").strip()
                    if txt:
                        raw_segments.append({"start": seg.start, "end": seg.end, "text": txt})

            if not raw_segments:
                raise EmptyAudioError("No intelligible speech detected in the audio file. Please check microphone levels or upload a clearer recording.")

            if progress_cb:
                progress_cb(94.0, "Assigning speaker roles (Agent / Customer)...", len(raw_segments))

            assigned_segments, reliable, speaker_note = assign_speaker_roles(raw_segments)
            transcript = format_segments_transcript(assigned_segments)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            if progress_cb:
                progress_cb(100.0, "Transcription ready for review", len(assigned_segments))

            return {
                "filename": os.path.basename(filename or "recording.webm"),
                "model_name": self.model_name,
                "language": getattr(info, "language", language) or language,
                "duration_sec": round(duration, 2),
                "transcription_ms": elapsed_ms,
                "segments": assigned_segments,
                "transcript": transcript,
                "speaker_auto_reliable": reliable,
                "speaker_note": speaker_note,
            }
        except (AudioValidationError, EmptyAudioError, SpeechModelUnavailableError):
            raise
        except Exception as exc:
            raise AudioValidationError(f"Failed to decode or transcribe audio: {exc}") from exc
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass


class TranscriptionJobManager:


    def __init__(self, stt_service: SpeechToTextService) -> None:
        self.stt_service = stt_service
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start_job(self, filename: str, audio_bytes: bytes, language: str = "en") -> dict[str, Any]:
        self.stt_service.validate_audio(filename, audio_bytes)

        job_id = f"stt-{uuid.uuid4().hex[:10]}"
        initial = {
            "job_id": job_id,
            "status": "QUEUED",
            "percent": 5.0,
            "phase": "Queued for local Speech-to-Text...",
            "segments_count": 0,
            "result": None,
            "error": None,
            "error_code": None,
        }
        with self._lock:
            self._jobs[job_id] = initial

        t = threading.Thread(
            target=self._run_job,
            args=(job_id, filename, audio_bytes, language),
            daemon=True,
        )
        t.start()
        return dict(initial)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job is not None else None

    def _run_job(self, job_id: str, filename: str, audio_bytes: bytes, language: str) -> None:
        def on_progress(pct: float, phase: str, seg_cnt: int) -> None:
            with self._lock:
                self._jobs[job_id].update(
                    {
                        "status": "TRANSCRIBING",
                        "percent": pct,
                        "phase": phase,
                        "segments_count": seg_cnt,
                    }
                )

        try:
            res = self.stt_service.transcribe_bytes(
                filename,
                audio_bytes,
                language=language,
                progress_cb=on_progress,
            )
            with self._lock:
                self._jobs[job_id].update(
                    {
                        "status": "COMPLETED",
                        "percent": 100.0,
                        "phase": "Transcription ready for review",
                        "segments_count": len(res["segments"]),
                        "result": res,
                    }
                )
        except SpeechModelUnavailableError as exc:
            with self._lock:
                self._jobs[job_id].update(
                    {"status": "FAILED", "phase": "Speech model unavailable", "error": str(exc), "error_code": 503}
                )
        except EmptyAudioError as exc:
            with self._lock:
                self._jobs[job_id].update(
                    {"status": "FAILED", "phase": "Empty or silent audio", "error": str(exc), "error_code": 422}
                )
        except Exception as exc:
            with self._lock:
                self._jobs[job_id].update(
                    {"status": "FAILED", "phase": "Transcription failed", "error": str(exc), "error_code": 400}
                )
