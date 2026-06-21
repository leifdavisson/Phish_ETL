
## 2024-05-24 - [IP Spoofing Behind Reverse Proxies]
**Vulnerability:** Relying on `request.client.host` to log IP addresses fails behind reverse proxies (e.g. Caddy/Nginx) and enables IP spoofing. It also causes crashes if `request.client` evaluates to `None`.
**Learning:** FastAPI/Starlette needs robust proxy middleware or dedicated utility to accurately capture the real client IP.
**Prevention:** Always use `slowapi.util.get_remote_address(request)` (or equivalent proper extraction of `X-Forwarded-For` header) to reliably determine the client's actual IP address.

## 2024-05-24 - [Timing Attacks on Authentication]
**Vulnerability:** Using the `==` operator for sensitive string comparisons (e.g., passwords or tokens) introduces timing attack vulnerabilities because execution time correlates with the length of the matching prefix. Passing arbitrary payloads without type checking can cause a 500 error if `TypeError` occurs.
**Learning:** Sensitive strings should always be checked in constant time and robustly typed.
**Prevention:** Always use `secrets.compare_digest` for security-sensitive string comparisons. Strictly validate input types (e.g., `isinstance(password, str)`) before comparison to prevent `TypeError`.
