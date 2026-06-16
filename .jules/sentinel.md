## 2024-05-18 - Timing Attack and Proxy Bypass Vulnerabilities

**Vulnerability:**
1. Authentication checks (like `verify_admin`'s token comparison and `login`'s password comparison) used standard string comparison operators (`==`, `!=`).
2. Client IP extraction used `request.client.host`, which is susceptible to IP spoofing behind reverse proxies and leads to `AttributeError` during `TestClient` tests because `request.client` evaluates to `None`.

**Learning:**
1. Standard string comparisons short-circuit and execution time correlates with how many initial characters match, leading to timing attacks.
2. `request.client.host` is unreliable and potentially insecure when proxying through servers like Caddy. It also crashes tests using FastAPI's `TestClient` since the test environment mocks `request.client` as `None`. Type checking of `str` prior to string comparison avoids 500 errors.

**Prevention:**
1. Always use `secrets.compare_digest()` for security-sensitive string comparisons like password and token checks. Explicitly check for valid string type with `isinstance(val, str)` before calling it to prevent `TypeError`.
2. Always use `slowapi.util.get_remote_address(request)` for secure and test-safe client IP extraction rather than `request.client.host`.
