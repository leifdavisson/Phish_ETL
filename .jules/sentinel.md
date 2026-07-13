## 2026-07-13 - [IP Spoofing via request.client.host]
**Vulnerability:** IP Spoofing
**Learning:** Using `request.client.host` when behind a reverse proxy exposes the backend to IP spoofing since it trusts the `X-Forwarded-For` header or defaults to the proxy's IP. Additionally, it causes `AttributeError` crashes in `TestClient` because `request.client` evaluates to `None`.
**Prevention:** Use `slowapi.util.get_remote_address(request)` which safely extracts the client IP and handles `TestClient` correctly.

## 2026-07-13 - [Timing Attack in Auth Comparison]
**Vulnerability:** Timing Attack
**Learning:** String comparisons using `==` for authentication tokens or passwords can be prone to timing attacks because they fail fast on the first mismatched character.
**Prevention:** Use `secrets.compare_digest` combined with strict type checking (e.g., `isinstance(val, str)`) to safely perform constant-time comparisons.
