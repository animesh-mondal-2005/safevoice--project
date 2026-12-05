import os

from flask import Flask, jsonify, request
from waitress import serve

from safevoice.config import DEFAULT_DB_PATH
from safevoice.database import init_db
from safevoice.routes import bp
from safevoice.safety_engine import SafetyEngine
from safevoice.simulator import SimulationManager
from safevoice.speech_to_text import SpeechToTextService, TranscriptionJobManager


def create_app(db_path: str | None = None, seed: bool = True) -> Flask:
    target_db = db_path or os.environ.get("SAFEVOICE_DB_PATH", DEFAULT_DB_PATH)
    init_db(target_db, seed=seed)

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["DB_PATH"] = target_db
    app.config["JSON_SORT_KEYS"] = False

    engine = SafetyEngine(db_path=target_db, enable_nlp=True)
    sim_manager = SimulationManager(engine=engine, db_path=target_db)
    stt_service = SpeechToTextService()
    stt_jobs = TranscriptionJobManager(stt_service=stt_service)
    app.config["SAFETY_ENGINE"] = engine
    app.config["SIM_MANAGER"] = sim_manager
    app.config["STT_SERVICE"] = stt_service
    app.config["STT_JOBS"] = stt_jobs

    app.register_blueprint(bp)

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
