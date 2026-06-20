## 2026-06-20 - Prevent Timing Attacks in Authentication
**Vulnerability:** Timing side-channel vulnerability in authentication endpoints. Using `==` or `!=` operators to compare secrets (like passwords and tokens) allows attackers to perform timing attacks to guess the secret character by character.
**Learning:** String comparison operators in Python fail fast, returning as soon as a character mismatch is found. This variable execution time leaks information about the correct secret.
**Prevention:** Always use `secrets.compare_digest()` for security-sensitive string comparisons to ensure constant-time comparison. Ensure the input is strictly validated as a string (e.g., using `isinstance()`) before passing it to `compare_digest` to prevent `TypeError` exceptions.

## 2026-06-20 - Prevent IP Spoofing Behind Reverse Proxies
**Vulnerability:** IP spoofing in audit logs and rate limiting. The application was directly accessing `request.client.host`, which is inaccurate and insecure when deployed behind a reverse proxy (like Caddy or Nginx).
**Learning:** When behind a reverse proxy, the direct client IP is the proxy's IP. Furthermore, accessing `request.client.host` causes `AttributeError` crashes during testing with FastAPI's `TestClient` because `request.client` evaluates to `None` in the simulated test environment.
**Prevention:** Always use `slowapi.util.get_remote_address(request)` or properly configured trusted proxy middleware (e.g., `uvicorn --proxy-headers`) to reliably and securely extract the real client IP address from standard headers like `X-Forwarded-For`.
