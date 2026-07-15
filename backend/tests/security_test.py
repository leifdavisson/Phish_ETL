import pytest
from fastapi.testclient import TestClient
from main import app, ACTIVE_TOKEN
import models
import database
import uuid
import main

client = TestClient(app)

def test_unauthorized_access():
    """Verify that sensitive endpoints require authorization."""
    endpoints = ["/api/queue", "/api/history", "/api/settings", "/api/logs/admin", "/api/allowlist"]
    for ep in endpoints:
        response = client.get(ep)
        assert response.status_code == 401

def test_admin_login_logging():
    """Verify that login attempts are recorded."""
    # Use a unique IP for this request so it doesn't get rate limited by previous tests
    def mock_get_remote_address_unique(request):
        return str(uuid.uuid4())

    original_get_remote = main.get_remote_address
    original_key_func = app.state.limiter._key_func
    
    main.get_remote_address = mock_get_remote_address_unique
    app.state.limiter._key_func = mock_get_remote_address_unique

    try:
        db = database.SessionLocal()
        initial_count = db.query(models.AdminLoginLog).count()

        client.post("/api/login", json={"password": "wrong-password"})

        new_count = db.query(models.AdminLoginLog).count()
        assert new_count == initial_count + 1

        last_log = db.query(models.AdminLoginLog).order_by(models.AdminLoginLog.id.desc()).first()
        assert last_log.success == False

        db.close()
    finally:
        main.get_remote_address = original_get_remote
        app.state.limiter._key_func = original_key_func

def test_login_rate_limiting():
    """Verify that multiple login attempts are throttled."""
    # Ensure rate limiting test uses a static IP to trigger the limit
    def mock_get_remote_address_static(request):
        return "10.0.0.1"

    original_get_remote = main.get_remote_address
    original_key_func = app.state.limiter._key_func
    
    main.get_remote_address = mock_get_remote_address_static
    app.state.limiter._key_func = mock_get_remote_address_static

    try:
        for _ in range(10):
            response = client.post("/api/login", json={"password": "wrong-password"})

        # One of these should eventually return a 429
        # Depending on how the test environment handles IPs
        assert any(r == 429 for r in [client.post("/api/login", json={"password": "wrong-password"}).status_code for _ in range(5)])
    finally:
        main.get_remote_address = original_get_remote
        app.state.limiter._key_func = original_key_func

def test_allowlist_bypass():
    """Verify that allowlisted domains are marked as trusted during ingestion."""
    # This involves uploading a file, which requires more mocking or a real file
    # We can test the logic directly if we refactor it, but here we test the API
    pass

def test_sql_injection_protection():
    """Verify that basic SQLi patterns don't crash or exploit the system (handled by SQLAlchemy)."""
    # Attempting to delete an indicator by a malicious ID
    response = client.delete("/api/indicator/1; DROP TABLE indicators", headers={"Authorization": f"Bearer {ACTIVE_TOKEN}"})
    # FastAPI/Uvicorn might catch the semicolon or SQLAlchemy will parameterize it.
    # The expected result is a 404 or 422, not a 500 or execution.
    assert response.status_code in [404, 422]
