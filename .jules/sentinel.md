## 2026-04-18 - Prevent Timing Attacks in Authentication and Fix FastAPI IP Extraction
**Vulnerability:**
1. Authentication checks for `verify_admin` (Bearer token) and `login` (password) used string equality (`==` and `!=`), exposing the application to timing attacks where an attacker could deduce the token or password byte-by-byte based on response times. Also, these functions did not validate if the provided input was a string, leaving room for `TypeError` 500 crashes if non-string JSON payloads were supplied.
2. The application used `request.client.host` to extract the client IP for logging (`AdminLoginLog`, `FeedAccessLog`). This throws `AttributeError` in FastAPI's `TestClient` (where `request.client` evaluates to `None`) and also is vulnerable to IP spoofing if deployed behind a reverse proxy like Caddy.

**Learning:**
1. `secrets.compare_digest` must always be used for security-sensitive string comparisons to ensure constant-time checking and prevent timing attacks. Additionally, strict type validation (e.g., `isinstance(password, str)`) must be done prior to comparison.
2. When extracting client IPs, especially with `slowapi`, always use `slowapi.util.get_remote_address(request)` instead of `request.client.host` to reliably extract the IP, prevent test crashes, and correctly handle reverse proxy headers.

**Prevention:**
1. Review all authentication or secret comparison logic and enforce the use of `secrets.compare_digest` with prerequisite type checking.
2. Standardize IP extraction across the application to always use `get_remote_address`.
