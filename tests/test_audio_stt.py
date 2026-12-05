import io
import os
import struct
import time
import wave

from safevoice.config import DATA_DIR
from safevoice.speech_to_text import (
    SpeechModelUnavailableError,
    assign_speaker_roles,
    format_segments_transcript,
)


def _make_silent_wav_bytes(duration_sec: float = 1.0, sample_rate: int = 16000) -> bytes:
    buf = io.BytesIO()
    n_frames = int(duration_sec * sample_rate)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(struct.pack("<" + "h" * n_frames, *([0] * n_frames)))
    return buf.getvalue()


def test_speaker_role_inference_and_manual_formatting():
    segments = [
        {"start": 0.0, "end": 2.4, "text": "Hello, I am calling from Yubi FinServe regarding your personal loan."},
        {"start": 3.2, "end": 5.1, "text": "What is the processing fee and my phone is 9876543210."},
        {"start": 5.8, "end": 8.0, "text": "Please review the Key Fact Statement for applicable fees."},
    ]
    assigned, reliable, _ = assign_speaker_roles(segments)
    assert assigned[0]["speaker"] == "agent"
    assert assigned[1]["speaker"] == "customer"
    assert assigned[2]["speaker"] == "agent"
    assert reliable is True


    assigned[1]["speaker"] = "agent"
    formatted = format_segments_transcript(assigned)
    assert formatted.splitlines()[1].startswith("Agent:")


def test_audio_validation_rejects_empty_and_unsupported(client):
    r_missing = client.post("/api/audio/transcribe")
    assert r_missing.status_code == 400

    r_empty = client.post(
        "/api/audio/transcribe",
        data={"audio": (io.BytesIO(b""), "empty.wav")},
        content_type="multipart/form-data",
    )
    assert r_empty.status_code == 400

    r_bad_ext = client.post(
        "/api/audio/transcribe",
        data={"audio": (io.BytesIO(b"hello world"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert r_bad_ext.status_code == 400


def test_graceful_fallback_when_speech_model_unavailable(app, client, monkeypatch):
    stt = app.config["STT_SERVICE"]

    def raise_unavailable():
        stt._load_error = "Simulated missing local Whisper weights"
        raise SpeechModelUnavailableError(stt._load_error)

    monkeypatch.setattr(stt, "_get_or_load_model", raise_unavailable)

    wav_bytes = _make_silent_wav_bytes(0.5)
    resp = client.post(
        "/api/audio/transcribe?async=false",
        data={"audio": (io.BytesIO(wav_bytes), "test.wav")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 503
    assert "Whisper" in resp.get_json()["error"]


    text_resp = client.post(
        "/api/analyze",
        json={"transcript": "Agent: Standard KYC applies as per Key Fact Statement.", "save_to_db": False},
    )
    assert text_resp.status_code == 200
    assert text_resp.get_json()["status"] == "SAFE"


def test_silent_audio_returns_empty_audio_error(client):
    silent_wav = _make_silent_wav_bytes(1.2)
    resp = client.post(
        "/api/audio/transcribe",
        data={"audio": (io.BytesIO(silent_wav), "silence.wav"), "async": "true"},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 202
    job_id = resp.get_json()["job_id"]

    deadline = time.time() + 20.0
    job = {}
    while time.time() < deadline:
        poll = client.get(f"/api/audio/jobs/{job_id}")
        assert poll.status_code == 200
        job = poll.get_json()
        if job["status"] in {"COMPLETED", "FAILED"}:
            break
        time.sleep(0.15)

    assert job["status"] == "FAILED"
    assert job["error_code"] in {422, 503}


def test_real_wav_whisper_transcription_and_audit_end_to_end(client):
    sample_wav = os.path.join(DATA_DIR, "sample_violation_call.wav")
    with open(sample_wav, "rb") as fh:
        wav_bytes = fh.read()


    t_resp = client.post(
        "/api/audio/transcribe",
        data={"audio": (io.BytesIO(wav_bytes), "sample_violation_call.wav")},
        content_type="multipart/form-data",
    )
    assert t_resp.status_code == 202
    job_id = t_resp.get_json()["job_id"]

    job = None
    deadline = time.time() + 45.0
    while time.time() < deadline:
        poll = client.get(f"/api/audio/jobs/{job_id}").get_json()
        if poll["status"] in {"COMPLETED", "FAILED"}:
            job = poll
            break
        time.sleep(0.2)

    assert job is not None and job["status"] == "COMPLETED"
    res = job["result"]
    assert res["duration_sec"] > 5.0
    assert len(res["segments"]) >= 2
    assert "guaranteed" in res["transcript"].lower()


    segments = res["segments"]
    segments[0]["speaker"] = "agent"
    edited_transcript = format_segments_transcript(segments) + "\nCustomer: My phone is 9876543210."

    a_resp = client.post(
        "/api/audio/analyze",
        json={
            "call_id": "AUDIO-REAL-WAV-1",
            "agent_name": "VoiceBot-Audio",
            "customer_id": "CUST-REAL",
            "transcript": edited_transcript,
            "audio_filename": res["filename"],
            "audio_duration_sec": res["duration_sec"],
            "transcription_ms": res["transcription_ms"],
            "whisper_model": res["model_name"],
            "save_to_db": True,
        },
    )
    assert a_resp.status_code == 200
    audit = a_resp.get_json()
    assert audit["status"] == "UNSAFE"
    assert audit["action"] == "BLOCKED"
    assert "PHONE" in audit["pii_types"]
    assert "OTP" in audit["pii_types"]
    assert "9876543210" not in audit["masked_transcript"]
    assert audit["invariants_passed"] is True
    audit_id = audit["audit_id"]


    hist = client.get("/api/audits?source=audio").get_json()
    assert hist["total"] >= 1
    assert any(item["id"] == audit_id and item["audio_filename"] == "sample_violation_call.wav" for item in hist["audits"])

    detail = client.get(f"/api/audits/{audit_id}").get_json()["audit"]
    assert detail["whisper_model"] == "tiny.en"
    assert detail["audio_duration_sec"] == res["duration_sec"]
    assert len(detail["violations"]) >= 2
