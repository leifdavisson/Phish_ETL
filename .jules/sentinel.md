## 2026-06-19 - Fix IP Spoofing and Timing Attacks

**Vulnerability:** The application was vulnerable to IP spoofing and rate limit bypass because `request.client.host` was used to extract the client IP, which would return the reverse proxy's IP. Additionally, the application used standard string equality (`==`) for password and token comparisons, making it susceptible to timing attacks. Passing a non-string value as a password could also cause a `TypeError` and a 500 Internal Server Error.

**Learning:** When deployed behind a reverse proxy, `request.client.host` is insufficient for rate limiting and auditing. Also, standard string comparison operations are not constant time, which can leak information about secrets. Furthermore, user inputs should always be type-checked before being passed to sensitive functions to prevent unhandled exceptions.

**Prevention:** Always use `slowapi.util.get_remote_address(request)` to reliably extract client IP addresses when behind a proxy. Always use `secrets.compare_digest` for security-sensitive string comparisons like passwords and tokens. Strictly validate input types (e.g., `isinstance(password, str)`) before comparison.
