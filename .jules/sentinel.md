## 2024-05-24 - Prevent IP Spoofing and TestClient Crashes
**Vulnerability:** `request.client.host` evaluates to `None` in `TestClient` causing 500 crashes and is susceptible to IP spoofing behind reverse proxies.
**Learning:** Using `get_remote_address(request)` from `slowapi.util` correctly extracts IPs behind proxies and prevents crashes during test execution.
**Prevention:** Always use `get_remote_address(request)` instead of `request.client.host` to reliably extract client IP addresses.

## 2024-05-24 - Prevent Timing Attacks in Authentication
**Vulnerability:** Comparing passwords and tokens using `==` operators leaves the application vulnerable to timing attacks. Missing type checking on JSON payloads can cause 500 errors if an invalid type is passed to string operations.
**Learning:** Always use `secrets.compare_digest()` for secure string comparisons and explicitly validate input types (`isinstance()`) before operating on them.
**Prevention:** Strict type checking and `secrets.compare_digest` must be applied to all authentication operations to ensure constant-time execution and prevent unexpected type errors.
