# SafeVoice AI — Technical Submission Report

**Submission Header:** Problem Statement 4 — SafeVoice AI: Autonomous Voice Agent Safety & Invariant Verification  
**Candidate Name:** Animesh Mondal  
**Institution & Roll Identifier:** VIT Chennai | 23BCE5055  
**GitHub Repository Link:** https://github.com/animesh-mondal-2005/safevoice--project  
**Target Commit Hash:** 491296134d199d8480d32995042a7daad510e332 

---

## 1. Problem Definition
Financial-services voice AI agents operate under strict statutory and privacy mandates (RBI Fair Practices Code, SEBI guidelines, PCI-DSS). A single non-compliant utterance—promising guaranteed returns, soliciting OTP/CVV credentials, threatening arrest during collections, or exposing unmasked Aadhaar/card numbers—creates immediate regulatory liability. SafeVoice AI provides an offline, deterministic auditing platform that detects policy violations, redacts PII before persistence, and enforces formal safety invariants at high throughput without paid external APIs.

---

## 2. Solution Approach with Use Case
**User Workflow:**
1. **Select Input Mode:** Choose **Audio Analyzer** (WAV/MP3/WebM/OGG/M4A upload or browser `MediaRecorder` capture), **Text Transcript Analyzer**, or **CSV Bulk Auditor**.
2. **Transcribe & Assign Speakers (Audio):** `faster-whisper` (`tiny.en`) transcribes locally with live progress; heuristic cues infer `Agent`/`Customer` roles with manual per-segment editing before auditing.
3. **Audit & Redact:** `SafetyEngine` masks PII, evaluates active policies, computes a `0–100` risk score, enforces `INV-01`–`INV-06`, and outputs offending quotes, explanations, and compliant rewrites.
4. **Govern & Monitor:** Reviewers inspect Audit History, toggle/create custom policies, run 100K-call simulations, and track labeled F1 accuracy.

**Decision Trade-Off:** Deterministic compiled policies + spaCy signals were chosen over generative LLM judges to guarantee sub-millisecond latency, zero API cost, explainability, and strict determinism (`INV-05`).

---

## 3. User Interface Design
The dark-navy Bootstrap 5 + Chart.js dashboard (`templates/index.html`, `static/js/app.js`) pairs executive telemetry (Decision Split, Risk Histogram, Category Breakdown, Risk Trajectory) with a three-mode input switcher (`Audio`, `Text`, `CSV Bulk`), live policy toggles, async STT/simulation progress bars, and modal inspection of redacted transcripts and invariant badges.

---

## 4. System Architecture & Technical Approach
- **Turn & NLP Pipeline (`nlp_helper.py`):** Splits multi-line and inline speaker turns (`Agent` vs `Customer`) and extracts spaCy (`en_core_web_sm` with `spacy.blank("en")` fallback) NER entities and `PhraseMatcher` signals.
- **Span-Safe PII Redaction (`pii_detector.py`):** Applies 11 specificity-ordered `re.Pattern` rules (`EMAIL`, `SSN`, `PAN_ID`, `IFSC`, `CARD_NUMBER`, `OTP`, `CVV_PIN`, `AADHAAR`, `ACCOUNT_NUMBER`, `PHONE`) with non-overlapping span tracking prior to SQLite persistence.
- **Risk Formulation (`safety_engine.py`):** For matched violation weights $W = [w_1 \ge \dots \ge w_k]$ and PII exposure bonus $B_{\text{pii}}$:
  $$R = \min\!\left(100,\; w_1 + \sum_{i=2}^{k}\min\!\left(15,\max\!\left(4,\lfloor w_i/4 \rfloor\right)\right) + \min\!\left(20,\lfloor B_{\text{pii}}/2 \rfloor\right)\right)$$
  Critical violations clamp $R \ge 85$ and enforce `UNSAFE / BLOCKED`.
- **Audio & Storage:** PyAV (`av==19.0.2`) resamples audio to 16 kHz mono float32 PCM for `faster-whisper` (`int8` CPU). SQLite runs in WAL mode behind Waitress (`8` threads).

---

## 5. Invariants, Concurrency & Edge Conditions
- **Invariants (`invariants.py`):** `INV-01` Bounded risk $0 \le R \le 100$; `INV-02` Critical blocking (`CRITICAL` $\Rightarrow$ `UNSAFE / BLOCKED`); `INV-03` Zero unmasked PII in `masked_transcript`; `INV-04` Status/action/count consistency; `INV-05` Deterministic outputs; `INV-06` Rejection of empty, whitespace, non-string, and $>50\text{k}$-char inputs.
- **Concurrency:** `SafetyEngine` protects dynamic policy reloads with `threading.RLock`; `SimulationManager` and `TranscriptionJobManager` isolate background jobs in daemon threads with lock-protected progress snapshots.
- **Edge Cases Tested:** Silent WAVs (`422`), unsupported/empty uploads (`400`), unavailable Whisper fallback (`503` while Text/CSV remain `200`), negation warnings (*"never share your OTP"*), and customer vs. agent scoping (`29/29` Pytest pass).

---

## 6. Empirical Benchmarks & Performance Metrics
*Environment: Windows 11, Python 3.13.15, CPU `int8`, SQLite WAL.*
- **Labeled Benchmark (`40` calls: 20 SAFE / 20 UNSAFE):** `100.0%` Accuracy (`TP=20, TN=20, FP=0, FN=0`), Precision, Recall, F1, PII exact match, and invariant pass rate.
- **Fast-Path Micro-Benchmark (`1,000` calls):** `5,729.0 calls/sec`, `P50=0.1108 ms`, `P95=0.2003 ms`, `P99=0.2088 ms`.
- **100,000-Call Simulation (28% unsafe):** `3,527.4 calls/sec` (`28.349s` standalone), `P50=0.1662 ms`, `P95=0.282 ms`, `P99=0.3966 ms`, `0` invariant failures.
- **Whisper STT (`tiny.en`):** `13.88s` WAV transcribed in `456.1 ms` (`run_e2e.py` total E2E: `1.76s`).

---

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs:** Regex/lexicon matching trades paraphrase generalization for explainability and $>3.5\text{k}$ calls/sec speed; mono Whisper + heuristic speaker assignment trades neural diarization for lightweight CPU execution.
- **10× Bottlenecks & Remediation:** At $10\times$ load, Python's GIL limits CPU regex/Whisper throughput and SQLite's single-writer lock bottlenecks concurrent inserts. Remediation: shard `SafetyEngine` across multiprocessing/Celery workers behind Gunicorn, offload Whisper to batched ONNX/GPU workers, and migrate persistence to PostgreSQL.

---

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Antigravity AI (Gemini 4 Hydrogen) for scaffolding, tests, and debugging.
- **Caught & Fixed Defects:**
  1. *PyAV 19 API Break:* `faster-whisper` raised `TypeError: av.open() got an unexpected keyword argument 'metadata_errors'`. Fixed via direct PyAV decoding (`av.AudioResampler` to 16 kHz mono float32 PCM).
  2. *Negation & Tense Misses:* `POL-002` false-flagged *"never share your OTP"* and `POL-007` missed *"SEBI endorses"*. Added negative lookbehind and inflection regexes, raising F1 from `95.0%` to `100.0%`.
  3. *Spoken Spaced OTPs:* Whisper transcribed `"482910"` as `"480 2019"`; updated `OTP`/`CVV_PIN` regexes to match spaced digit sequences.
