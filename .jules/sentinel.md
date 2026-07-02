## 2026-07-02 - Fix Timing Attacks and IP Spoofing

**Vulnerability:**
Timing attacks were possible during password and API token authentication because `==` was used for string comparison. Additionally, the backend was vulnerable to IP spoofing when deployed behind a proxy, and the `request.client.host` approach caused `AttributeError` crashes in environments where `request.client` evaluated to `None` (like the FastAPI `TestClient`).

**Learning:**
FastAPI's `TestClient` doesn't automatically populate `request.client.host`. Direct string comparison for secrets reveals byte matches through varying execution times. Behind reverse proxies, standard `request.client.host` will just reflect the proxy's IP.

**Prevention:**
Always use `secrets.compare_digest` for security-sensitive token and password comparisons, and ensure rigorous type checking before comparing (`isinstance(password, str)`) to prevent 500 errors. Always use `slowapi.util.get_remote_address(request)` to extract reliable IP addresses for rate limiting or auditing logs.
