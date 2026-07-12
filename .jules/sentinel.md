## 2026-07-12 - Prevent IP Spoofing and Timing Attacks
**Vulnerability:** `request.client.host` can be None behind reverse proxies or in tests causing 500 crashes, and is susceptible to IP spoofing. Admin password check was susceptible to timing attacks using `==`.
**Learning:** Always use `get_remote_address` from `slowapi.util` for reliable and secure client IP resolution. Use `secrets.compare_digest` with type checking for sensitive string comparisons.
**Prevention:** Hardcode `get_remote_address(request)` for IP fetching instead of `request.client.host`. Sanitize inputs and compare secrets securely.
