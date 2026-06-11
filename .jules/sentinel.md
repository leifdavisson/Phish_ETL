## 2024-06-11 - Timing Attacks and Type Validation with compare_digest
**Vulnerability:** Weakness against timing attacks during string comparison (e.g. `==` for passwords or tokens) and potential for `TypeError` causing a 500 Server Error if user sends incorrect payload types (e.g., `{"password": 123}`).
**Learning:** Using `==` on secrets leaks token/password lengths and characters via timing attacks. Furthermore, passing an integer to `secrets.compare_digest` raises a `TypeError` which could crash the API or be used for DoS.
**Prevention:** Always use `secrets.compare_digest(a, b)` for secret string comparisons to prevent timing side channels. Always validate input types (e.g., `isinstance(password, str)`) before passing to `compare_digest` to ensure type stability.

## 2024-06-11 - TestClient Crash and IP Spoofing
**Vulnerability:** `request.client.host` evaluates to `None` when hit by FastAPI `TestClient`, and is also vulnerable to IP spoofing when behind a proxy.
**Learning:** Relying on `request.client.host` causes runtime crashes in tests (AttributeError) and fails to parse `X-Forwarded-For` proxy headers correctly.
**Prevention:** Use `slowapi.util.get_remote_address(request)` instead of `request.client.host` for extracting client IPs to ensure testability and prevent IP spoofing behind reverse proxies.
