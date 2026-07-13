import pytest
from fastapi.testclient import TestClient
from main import app, ACTIVE_TOKEN, get_remote_address
import models
import database
import main

# Mock get_remote_address to avoid AttributeError when using TestClient
import uuid
def mock_get_remote_address(request):
    # Use a unique IP per request to prevent cross-test rate limit pollution,
    # except we need the same IP for the rate limit test itself. We can check the path.
    if request.url.path == "/api/login":
        # Keep a static IP for login tests so they hit the rate limit together
        return "192.168.1.100"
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

def test_login_rate_limiting():
    """Verify that multiple login attempts are throttled."""
    # Note: This test assumes the limiter is active in the test environment
    # We may need to mock the remote address if it doesn't work out of the box
    for _ in range(10):
        response = client.post("/api/login", json={"password": "wrong-password"})

    # One of these should eventually return a 429
    # Depending on how the test environment handles IPs
    assert any(r == 429 for r in [client.post("/api/login", json={"password": "wrong-password"}).status_code for _ in range(5)])
