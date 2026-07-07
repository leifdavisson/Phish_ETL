## 2025-02-27 - Security Fixes: Authentication Timing Attacks & Proxy IP Spoofing
**Vulnerability:**
1. Use of basic `==` or `!=` operators for string comparisons on sensitive secrets (tokens and passwords) enables timing attacks. Furthermore, comparing user-submitted JSON payload attributes without explicit type checking enables 500 `TypeError` crashes.
2. Hardcoding `request.client.host` for IP logging leaves the application vulnerable to IP spoofing when deployed behind a reverse proxy, and fails with `AttributeError` when using FastAPI `TestClient` (as `request.client` evaluate to `None`).

**Learning:**
1. FastAPI/Python does not implicitly protect against timing differences when performing string equality checks. Furthermore, API parameters typed generically as `dict` will not perform standard Pydantic validation.
2. In production deployments, client IPs are often obscured by proxies like Caddy or Nginx. FastAPI's `TestClient` object also differs from a true ASGI server context since it uses mock requests without real socket connections.

**Prevention:**
1. Always use `secrets.compare_digest` for security-sensitive token/password verification. Make sure you validate variable types (e.g. `isinstance(password, str)`) to prevent crashing the server on malformed payloads.
2. Always import and use `slowapi.util.get_remote_address` to reliably resolve client IPs via standard HTTP headers (like `X-Forwarded-For`) to prevent spoofing and to seamlessly handle `TestClient` requests during testing. Mock this function when running unit tests that utilize the `TestClient`.
