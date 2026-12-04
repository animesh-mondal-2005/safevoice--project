import pytest

from app import create_app
from safevoice.database import init_db
from safevoice.safety_engine import SafetyEngine


@pytest.fixture()
def temp_db(tmp_path):
    db_file = str(tmp_path / "test_safevoice.db")
    init_db(db_file, seed=True)
    return db_file


@pytest.fixture()
def engine(temp_db):
    return SafetyEngine(db_path=temp_db, enable_nlp=True)


@pytest.fixture()
def app(temp_db):
    application = create_app(db_path=temp_db, seed=True)
    application.config["TESTING"] = True
    return application


@pytest.fixture()
def client(app):
    return app.test_client()
