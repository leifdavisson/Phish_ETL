## 2026-06-18 - Fix IP Spoofing via `request.client.host`
**Vulnerability:** IP spoofing in ASGI application when extracting client IP address. `request.client.host` directly reads the connecting socket without respecting proxy headers.
**Learning:** `request.client` can also be `None` in some testing environments (like FastAPI's `TestClient` without specifying `client` args) causing an `AttributeError`.
**Prevention:** Use `slowapi.util.get_remote_address(request)` (or equivalent header parsers like `X-Forwarded-For`) to robustly and securely resolve client IPs.