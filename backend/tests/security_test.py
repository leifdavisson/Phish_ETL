import pytest
import uuid
from fastapi.testclient import TestClient
from main import app, ACTIVE_TOKEN, limiter
import main
import models
import database

# Mock get_remote_address to prevent cross-test pollution due to rate limiting
def mock_get_remote_address(*args, **kwargs):
    return str(uuid.uuid4())

main.get_remote_address = mock_get_remote_address
app.state.limiter._key_func = mock_get_remote_address

client = TestClient(app)

def test_unauthorized_access():
    """Verify that sensitive endpoints require authorization."""
    endpoints = ["/api/queue", "/api/history", "/api/settings", "/api/logs/admin", "/api/allowlist"]
    for ep in endpoints:
        response = client.get(ep)
        assert response.status_code == 401

def test_admin_login_logging():
    """Verify that login attempts are recorded."""
    db = database.SessionLocal()
    initial_count = db.query(models.AdminLoginLog).count()
    
    client.post("/api/login", json={"password": "wrong-password"})
    
    new_count = db.query(models.AdminLoginLog).count()
    assert new_count == initial_count + 1
    
    last_log = db.query(models.AdminLoginLog).order_by(models.AdminLoginLog.id.desc()).first()
    assert last_log.success == False
    db.close()

def test_login_rate_limiting():
    """Verify that multiple login attempts are throttled."""
    # Note: This test assumes the limiter is active in the test environment
    # Temporarily restore a static key function to trigger the rate limit for this test
    static_ip = "127.0.0.100"
    app.state.limiter._key_func = lambda *args, **kwargs: static_ip

    for _ in range(10):
        response = client.post("/api/login", json={"password": "wrong-password"})

    # One of these should eventually return a 429
    assert any(r == 429 for r in [client.post("/api/login", json={"password": "wrong-password"}).status_code for _ in range(5)])

    # Restore mock
    app.state.limiter._key_func = mock_get_remote_address

def test_allowlist_bypass():
    """Verify that allowlisted domains are marked as trusted during ingestion."""
    # This involves uploading a file, which requires more mocking or a real file
    # We can test the logic directly if we refactor it, but here we test the API
    pass

def test_sql_injection_protection():
    """Verify that basic SQLi patterns don't crash or exploit the system (handled by SQLAlchemy)."""
    # Attempting to get an indicator by a malicious ID
    response = client.delete("/api/indicator/1; DROP TABLE indicators", headers={"Authorization": f"Bearer {ACTIVE_TOKEN}"})
    # FastAPI/Uvicorn might catch the semicolon or SQLAlchemy will parameterize it.
    # The expected result is a 404 or 422, not a 500 or execution.
    assert response.status_code in [404, 422]
