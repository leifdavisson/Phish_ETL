## 2025-02-21 - Authentication Timing Attacks and TestClient IP Extraction

**Vulnerability:** The `/api/login` endpoint compared passwords using a standard `==` string comparison, which is susceptible to timing attacks, and crashed due to `TypeError` if a non-string payload was provided. Additionally, accessing `request.client.host` to log IP addresses fails (causes an `AttributeError`) when tested via `FastAPI`'s `TestClient` (because `request.client` evaluates to `None`) and is vulnerable to IP spoofing when deployed behind a reverse proxy.

**Learning:** String comparisons for sensitive values like passwords must use constant-time operations. Input types must be explicitly validated before executing such operations. Relying on `request.client.host` is insecure in proxy environments and fundamentally incompatible with `TestClient` without additional mocking, making tests brittle and potentially causing production 500 errors.

**Prevention:** Always use `secrets.compare_digest` combined with input type validation (e.g., `isinstance(val, str)`) for secret comparisons. Always use `slowapi.util.get_remote_address(request)` to extract client IPs securely and reliably, which transparently handles proxy headers and falls back gracefully when `request.client` is `None` (as in `TestClient`).
