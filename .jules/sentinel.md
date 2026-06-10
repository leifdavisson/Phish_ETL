## 2024-06-10 - Protect Against Timing Attacks in Password Validation

**Vulnerability:** The application used a simple string comparison (`==`) for verifying the admin password, making it susceptible to timing attacks.

**Learning:** When comparing sensitive strings like passwords or tokens, Python's `secrets.compare_digest()` must be used to perform constant-time comparisons. Additionally, `secrets.compare_digest()` strictly requires string or bytes arguments, so it is necessary to check `isinstance(password, str)` before calling it to prevent `TypeError` causing a 500 error on invalid payload types.

**Prevention:** Always use `secrets.compare_digest()` for password or token validation, and ensure robust input type validation is implemented before performing cryptographic comparisons.
