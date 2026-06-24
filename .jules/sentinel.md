## 2025-06-24 - IP Spoofing & Timing Attack Prevention

**Vulnerability:**
1. Direct use of `request.client.host` in FastAPI leads to IP spoofing when behind a reverse proxy (e.g. Caddy/Nginx) and also causes `AttributeError` crashes in Pytest `TestClient` where `request.client` is None.
2. Direct string comparisons (`==`) were used for validating authentication secrets (`ADMIN_PASSWORD`, `ACTIVE_TOKEN`), which exposes the application to timing attacks.

**Learning:**
1. The built-in FastAPI request object needs the `get_remote_address` utility from `slowapi.util` to safely and reliably resolve the client IP, both securely parsing `X-Forwarded-For` when configured and preventing crashes in test environments.
2. Secure secret checking must always use `secrets.compare_digest` in combination with type checking (e.g. `isinstance(auth, str)`) to prevent both timing attacks and potential 500 TypeErrors.

**Prevention:**
1. Always use `get_remote_address(request)` instead of `request.client.host` when logging or rate-limiting by IP.
2. Standardize all authentication checks to strictly use `secrets.compare_digest` and validate variable types prior to comparison.
