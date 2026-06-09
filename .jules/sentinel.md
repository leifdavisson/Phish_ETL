## 2026-06-09 - Fix TestClient Host Access and Spoofable IP Address Bug
**Vulnerability:** IP spoofing risk + Server Crash in Testing due to `request.client.host` usage when deployed behind a reverse proxy or tested with `TestClient`.
**Learning:** `request.client.host` directly reads the client IP from the raw TCP connection, which causes two problems: 1) Behind a reverse proxy, it returns the proxy's IP, making IP spoofing trivial. 2) In tests using `fastapi.testclient.TestClient`, `request.client` evaluates to `None`, resulting in an `AttributeError: 'NoneType' object has no attribute 'host'` crash.
**Prevention:** Always use `slowapi.util.get_remote_address(request)` or a similarly configured middleware to safely extract client IP addresses. This correctly parses `X-Forwarded-For` and `X-Real-IP` headers and handles the test environment gracefully.

## 2026-06-09 - Fix Pytest Rate Limiter Side Effects
**Vulnerability:** Not a direct vulnerability, but a testing reliability issue where rate limiter state persists across Pytest tests when using the same mocked IP.
**Learning:** `TestClient` shares the application state, so any `test_rate_limiting` logic testing 429 status codes will affect subsequent tests if they rely on the same mocked client IP address and hit the rate-limited endpoint.
**Prevention:** Order testing methods carefully so rate-limiting stress tests occur *after* other functional tests targeting the same endpoints, or mock a different IP for the rate-limiting tests.

## 2026-06-09 - FastAPI DELETE Endpoint Method Mismatch in Tests
**Vulnerability:** False sense of security from tests failing due to an unexpected status code (405 instead of 404/422).
**Learning:** The SQL injection protection test was querying a DELETE route (`/api/indicator/{indicator_id}`) with an HTTP GET request, resulting in a `405 Method Not Allowed`. This masked the actual validation logic testing for SQL injection protection.
**Prevention:** Ensure integration or security tests always align with the exact HTTP method configured in the FastAPI route definitions.
