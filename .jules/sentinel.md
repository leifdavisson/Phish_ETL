## 2024-06-12 - [Constant Time Comparison for Auth]
**Vulnerability:** Timing attacks on password and token verification in `/api/login` and `verify_admin` endpoints.
**Learning:** Using simple equality operators (`==`) for sensitive string comparisons like passwords and tokens allows attackers to perform timing attacks by measuring the time it takes for the comparison to fail.
**Prevention:** Always use `secrets.compare_digest` for security-sensitive string comparisons. Additionally, explicitly encode strings to bytes and perform type checking to prevent `TypeError`s or timing vulnerabilities involving non-ASCII characters or unexpected types.
