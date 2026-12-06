# SafeVoice AI — Autonomous Voice Agent Safety & Invariant Verification

**SafeVoice AI** is a full-stack financial-services compliance auditing and invariant-verification platform built for **Problem Statement 4 of the VIT × Yubi Engineering Campus Challenge**. It audits customer–agent voice transcripts for policy violations, privacy breaches, misleading financial claims, unauthorized underwriting promises, PII exposure, and coercive collection tactics—while enforcing formal safety invariants deterministically with zero paid API keys.

---

## One-Command Execution Routine (Including Whisper STT)

Run the entire solution end-to-end on sample evaluation data (local `faster-whisper` audio transcription on `data/sample_violation_call.wav`, CSV bulk auditing on `data/sample_bulk_calls.csv`, 40-call labeled accuracy evaluation on `data/labeled_benchmark.json`, and formal invariant verification `INV-01`–`INV-06`) in a single command:

- **Docker (builds image with `en_core_web_sm` + `faster-whisper tiny.en` and executes E2E evaluation):**
  ```bash
  docker build -t safevoice-ai . && docker run --rm safevoice-ai python run_e2e.py
  ```
- **Makefile (Linux/macOS/WSL):**
  ```bash
  make run
  ```
- **Windows PowerShell (local Python):**
  ```powershell
  pip install -r requirements.txt; python run_e2e.py
  ```
  *(Pass `--serve` — e.g., `python run_e2e.py --serve` — to launch the web dashboard at `http://127.0.0.1:5000` immediately after evaluation.)*

---

## Key Capabilities

1. **Executive Compliance Dashboard**: Real-time KPIs (total calls audited, compliance rate, average risk score, blocked critical calls, PII tokens redacted, invariant pass rate) and interactive Chart.js visualizations backed by SQLite.
2. **Three Distinct Input Modes**:
   - **Audio Analyzer (Speech-to-Text)**: Upload WAV/MP3/M4A/OGG/WebM/FLAC/AAC recordings or capture live browser microphone audio via the `MediaRecorder` API; transcribe locally using `faster-whisper` (`tiny.en`, no paid APIs), inspect/reassign `Agent` / `Customer` speaker roles, edit the transcript, and submit to the Safety Engine.
   - **Text Transcript Analyzer**: Speaker-turn parsing (`Agent:` / `Customer:`), deterministic policy violation detection with severity (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`), risk scoring (`0–100`), offending quote extraction, plain-English explanations, suggested compliant rewrites, and spaCy (`en_core_web_sm`) entity/lexicon enrichment.
   - **CSV Bulk Auditor**: Upload `.csv` files (or test with the built-in sample dataset), run deterministic batch audits inside an atomic SQLite transaction, inspect individual calls, and export results as CSV or JSON.
3. **PII Detection & Irreversible Redaction**: Detects and masks phone numbers, email addresses, bank account numbers, OTPs, CVV/PINs, credit/debit cards, Aadhaar, PAN, IFSC, and SSNs before persistence—so raw PII is never stored in SQLite.
4. **Dynamic Policy Management**: Create, edit, enable/disable, and delete custom regex or keyword policies via UI/API. Changes immediately recompile and reload the live `SafetyEngine`.
5. **Audit History Registry**: Search, filter (status, severity, source including `audio`/`single`/`bulk`/`seed`, risk range), paginate, inspect full modal reports, delete, and export audit records.
7. **100,000-Call Asynchronous Simulation**: Generates synthetic financial voice conversations and processes all 100,000 calls through the live `SafetyEngine` + `InvariantVerifier` in a non-blocking background thread while streaming progress, throughput (`calls/sec`), and exact `P50`, `P95`, and `P99` latencies.
8. **Formal Invariant Verification (`INV-01`–`INV-06`)**:
   - `INV-01`: Bounded integer risk scores (`0 <= risk_score <= 100`)
   - `INV-02`: Critical violation blocking (`CRITICAL` severity ⇒ `UNSAFE` + `BLOCKED`, `risk_score >= 85`)
   - `INV-03`: Privacy masking completeness (`0` unmasked PII patterns remain in persisted transcripts)
   - `INV-04`: Decision & severity consistency across `SAFE`/`APPROVED` and `UNSAFE`/`FLAGGED|BLOCKED`
   - `INV-05`: Deterministic evaluation across repeated runs
   - `INV-06`: Boundary input rejection for empty, whitespace, non-string, or oversized transcripts
9. **Performance Monitoring & Labeled Accuracy Benchmark**: Evaluates Precision, Recall, F1-Score, Confusion Matrix, per-category recall, and fast-path latency against a 40-case labeled financial voice dataset (`data/labeled_benchmark.json`).

---

## Project Structure

```text
├── app.py                        # Flask app factory & Waitress production server entry point
├── run_e2e.py                    # One-command E2E evaluation routine (STT, CSV, benchmark, invariants)
├── Makefile                      # Convenience targets (run, test, serve, docker)
├── requirements.txt              # Pinned Python dependencies
├── pytest.ini                    # Pytest configuration
├── Dockerfile                    # Container build definition
├── .dockerignore
├── README.md
├── SUBMISSION.md                 # VIT × Yubi Challenge submission report
├── safevoice/
│   ├── __init__.py
│   ├── config.py                 # Risk thresholds, severity weights, limits
│   ├── database.py               # SQLite schema, WAL setup, 12 built-in financial policies & seed data
│   ├── pii_detector.py           # Span-safe PII detector & redactor + unmasked-PII invariant check
│   ├── nlp_helper.py             # Turn parser & spaCy NER/PhraseMatcher signal enricher
│   ├── invariants.py             # Formal InvariantVerifier (INV-01..INV-06)
│   ├── safety_engine.py          # Core deterministic SafetyEngine & dynamic policy compiler
│   ├── simulator.py              # 100,000-call synthetic generator & async SimulationManager
│   ├── benchmark.py              # Labeled accuracy evaluator & 1,000-call micro-benchmark
│   ├── speech_to_text.py         # Local faster-whisper STT, PyAV decoding & speaker attribution
│   └── routes.py                 # Modular Flask Blueprint REST APIs
├── data/
│   ├── labeled_benchmark.json    # 40 ground-truth labeled conversations (20 SAFE, 20 UNSAFE)
│   ├── sample_transcripts.json   # Quick-load analyzer examples
│   ├── sample_bulk_calls.csv     # Sample CSV for bulk auditing
│   └── sample_violation_call.wav # Sample spoken financial call recording for Audio Analyzer
├── templates/
│   └── index.html                # Dark-navy Bootstrap 5 + Chart.js enterprise UI
├── static/
│   ├── css/styles.css            # Enterprise dark-navy theme
│   ├── js/app.js                 # Interactive SPA controller & polling engine
│   └── js/scene3d.js             # Lightweight 3D hero visualization
└── tests/
    ├── conftest.py
    ├── test_pii_detector.py
    ├── test_safety_engine.py
    ├── test_invariants.py
    ├── test_api.py
    ├── test_audio_stt.py
    └── test_simulation_benchmark.py
```

---

## Quick Start (Windows / Local)

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```
*(Note: If `en_core_web_sm` is not downloaded, `SafeVoice AI` automatically falls back to `spacy.blank("en")` with its built-in financial `PhraseMatcher`.)*

### 2. Run the Application
```powershell
python app.py
```
Open your browser at **http://127.0.0.1:5000**

### 3. Run Automated Tests
```powershell
pytest -v
```

### 4. Run with Docker
```bash
docker build -t safevoice-ai .
docker run -p 5000:5000 safevoice-ai
```

---

## REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service health, active policy version, NLP model, DB totals |
| `GET` | `/api/dashboard` | KPIs, decision split, risk histogram, category counts, recent audits |
| `POST` | `/api/analyze` | Analyze single text transcript & optionally persist audit |
| `GET` | `/api/audio/status` | Check local `faster-whisper` availability & supported audio formats |
| `POST` | `/api/audio/transcribe` | Upload audio (WAV/MP3/WebM/OGG/M4A/FLAC) for async or sync STT |
| `GET` | `/api/audio/jobs/<job_id>` | Poll Speech-to-Text progress, segments, and speaker roles |
| `POST` | `/api/audio/analyze` | Audit edited audio transcript via SafetyEngine & persist (`source=audio`) |
| `POST` | `/api/pii/mask` | Detect & mask PII in raw text |
| `GET` / `POST` | `/api/policies` | List all policies or create a custom policy (reloads engine) |
| `PUT` / `DELETE` | `/api/policies/<id>` | Update or delete a policy (reloads engine) |
| `PATCH` | `/api/policies/<id>/toggle` | Enable or disable a policy (reloads engine) |
| `POST` | `/api/bulk-audit` | Upload CSV or JSON batch for bulk auditing |
| `GET` | `/api/audits` | Search, filter, and paginate audit history |
| `GET` / `DELETE` | `/api/audits/<id>` | Inspect full audit details or delete record |
| `GET` | `/api/audits/export` | Export filtered audit history (`format=csv` or `json`) |
| `POST` | `/api/simulate` | Launch async 100k-call simulation job (`202 Accepted`) |
| `GET` | `/api/simulate/<job_id>` | Poll live progress, throughput, and P50/P95/P99 latency |
| `GET` | `/api/simulations` | List completed simulation runs |
| `POST` | `/api/invariants/verify` | Run full formal invariant verification suite (`INV-01`–`INV-06`) |
| `GET` | `/api/performance` | Evaluate labeled dataset accuracy & fast-path micro-benchmark |
