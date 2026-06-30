## 2024-06-30 - Fix timing attack vulnerabilities in authentication

**Vulnerability:** Timing attack vulnerabilities in authentication (`verify_admin` and `login` in `backend/main.py`). The code used simple string equality checks (`==` or `!=`) to compare authentication tokens and passwords.

**Learning:** Using simple string equality checks allows an attacker to deduce the correct password or token by measuring the time it takes for the comparison to fail. Python string comparison stops at the first mismatched character. A successful comparison will take slightly longer than an unsuccessful one.

**Prevention:** Always use `secrets.compare_digest` for security-sensitive string comparisons, such as passwords and authentication tokens, to prevent timing attacks. Strictly validate input types (e.g., `isinstance(password, str)`) before comparison to prevent `TypeError` causing a 500 error on invalid payload types. Also, always use `get_remote_address` for IP address extraction to reliably extract client IP addresses when deployed behind a reverse proxy, and to prevent `AttributeError` crashes in `TestClient`.
