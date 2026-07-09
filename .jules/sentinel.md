## 2026-07-09 - FastAPI TestClient IP Spoofing and AttributeError

**Vulnerability:** IP Spoofing and Test Environment Crash (AttributeError)
**Learning:** In FastAPI, using `request.client.host` can evaluate to `None` when running behind proxies (or in `TestClient`), leading to an `AttributeError`. Furthermore, relying on it allows IP spoofing via `X-Forwarded-For` headers if not properly managed.
**Prevention:** Always use `slowapi.util.get_remote_address(request)` which safely extracts the client IP address, handling proxy headers and resolving the `NoneType` issues in tests. Ensure tests that mock rate limiters override `get_remote_address` correctly.

## 2026-07-09 - Password Timing Attack Vulnerability

**Vulnerability:** Timing Attack via Plaintext Comparison
**Learning:** Comparing plaintext passwords using `==` operators is vulnerable to timing attacks as string comparison stops at the first differing character, revealing information about the password length or matching characters. Additionally, missing type checks before comparison can cause `TypeError` crashes (500 errors) when receiving non-string inputs.
**Prevention:** Always use `secrets.compare_digest()` for comparing security-sensitive strings, combined with strict type validation (e.g., `isinstance(password, str)`) before comparison.
