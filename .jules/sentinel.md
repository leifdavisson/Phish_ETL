## 2026-07-04 - Prevent Timing Attacks, 500 Errors, and IP Spoofing
**Vulnerability:**
1. Authentication checks (`login` and `verify_admin`) used standard string equality (`==`) which is susceptible to timing attacks, and `login` lacked type validation, meaning an unexpected payload (e.g., passing a list/dict instead of a string) could cause a 500 server error when comparing the password.
2. IP logging for rate limiting and auditing (`AdminLoginLog` and `FeedAccessLog`) used `request.client.host`, which is easily spoofed via headers like `X-Forwarded-For` when behind a reverse proxy (like Caddy). Additionally, `request.client.host` evaluates to `None` in testing environments (like FastAPI's `TestClient`), crashing tests.

**Learning:**
Standard equality checks for secrets allow attackers to measure response times to guess valid tokens character by character. Unvalidated input types can crash an endpoint when passed to string comparison logic. Extracting IP addresses securely in Python web apps requires accounting for proxy headers and testing environments.

**Prevention:**
1. Always use `secrets.compare_digest` for security-sensitive string comparisons (passwords, tokens) to prevent timing attacks, and strictly validate the input type (`isinstance(input, str)`) before comparison.
2. Use `slowapi.util.get_remote_address(request)` instead of `request.client.host` to securely and consistently extract client IPs. Explicitly mock this function when initializing test clients.
