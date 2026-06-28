## 2024-06-28 - Timing attacks and IP extraction vulnerabilities
**Vulnerability:** Simple string comparisons for passwords and tokens, as well as extracting IP from `request.client.host` which fails on reverse proxies.
**Learning:** `request.client.host` causes `AttributeError` when `request.client` evaluates to None in FastAPIs TestClient. Always consider timing attacks for secret validations.
**Prevention:** Always use `secrets.compare_digest` with input validation like `isinstance()` for secrets to prevent timing attacks. To extract IP properly use `slowapi.util.get_remote_address` which prevents IP spoofing in proxies and solves `AttributeError`s in TestClient.
