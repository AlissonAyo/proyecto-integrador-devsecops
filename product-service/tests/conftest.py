"""Shared fixtures for the product-service test suite.

Environment variables are set BEFORE importing ``app`` because
``app.core.config.Settings()`` is instantiated at import time.
All values are obvious dummies; no real service is contacted.
"""

import os
import uuid

os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_PORT", "5432")
os.environ.setdefault("DB_NAME", "test_db")
os.environ.setdefault("DB_USER", "test_user")
os.environ.setdefault("DB_PASSWORD", "test_password")
os.environ.setdefault("USER_SERVICE_URL", "http://user-service.invalid")
# Dummy key built at runtime (min_length=32 in Settings)
os.environ.setdefault("INTERNAL_API_KEY", "k" * 48)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.api.deps import get_db  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.base_class import Base  # noqa: E402
from app.main import app  # noqa: E402
from app.schemas.auth import AuthenticatedUser  # noqa: E402
from app.security.dependencies import get_current_user  # noqa: E402

# Register all models on Base.metadata (aliased so the name ``app``
# keeps pointing to the FastAPI instance)
from app.models import category as _m_category  # noqa: E402,F401
from app.models import product as _m_product  # noqa: E402,F401
from app.models import product_category as _m_pc  # noqa: E402,F401
from app.models import stock_movement as _m_sm  # noqa: E402,F401


API = settings.API_V1_STR


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    try:
        yield eng
    finally:
        Base.metadata.drop_all(bind=eng)
        eng.dispose()


@pytest.fixture
def db_session(engine):
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client(engine):
    """TestClient with SQLite DB and NO auth override.

    Used without the ``with`` context manager so the lifespan
    (real DB check + httpx client creation) never runs.
    """
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app, raise_server_exceptions=False)
    finally:
        app.dependency_overrides.clear()


def make_user(*roles: str) -> AuthenticatedUser:
    return AuthenticatedUser(
        userId=uuid.uuid4(),
        username="tester",
        email="tester@example.com",
        roles=list(roles),
    )


@pytest.fixture
def login_as(client):
    """Override get_current_user so requests run as a user with given roles."""

    def _login(*roles: str) -> TestClient:
        user = make_user(*roles)
        app.dependency_overrides[get_current_user] = lambda: user
        return client

    return _login


@pytest.fixture
def admin_client(login_as):
    return login_as("ADMIN")


@pytest.fixture
def internal_headers():
    return {"X-Internal-Api-Key": settings.INTERNAL_API_KEY}
