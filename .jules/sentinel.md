## 2026-07-03 - [Timing Attacks & IP Spoofing Fix]
**Vulnerability:**
- Timing attack vulnerabilities existed in `backend/main.py` where simple string equality checks (`==` or `!=`) were used for authentication tokens and passwords.
- IP spoofing vulnerability and 500 server crashes in `backend/main.py` caused by reading `request.client.host` for IP logging directly instead of securely resolving the true client IP, especially behind proxies.

**Learning:**
- Standard string comparison logic execution time can leak information about the target string character by character, allowing attackers to incrementally discover sensitive tokens and passwords over time.
- `request.client.host` evaluates to `None` when running unit tests using FastAPI's `TestClient` resulting in `AttributeError`. Additionally, without inspecting forwarding headers, proxy IPs will be incorrectly logged rather than the attacker's true IP.

**Prevention:**
- Always use constant-time string comparison methods like `secrets.compare_digest` for security-sensitive checks (tokens, passwords). Add type checking (`isinstance(input, str)`) before comparison to avoid runtime exceptions on mismatched data structures.
- Rely on standard robust methods for resolving client IPs such as `slowapi.util.get_remote_address` which automatically handles `X-Forwarded-For` and `X-Real-IP` headers correctly and prevents test suite crashes.
