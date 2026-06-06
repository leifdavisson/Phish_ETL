## 2026-06-06 - [Timing Attacks & IP Spoofing Fixes]
**Vulnerability:** String comparisons for passwords and tokens were vulnerable to timing attacks. IP addresses were read from `request.client.host`, which can be spoofed or mask the actual client when behind a reverse proxy.
**Learning:** Use `secrets.compare_digest` for all cryptographic/secret string comparisons. Use `slowapi.util.get_remote_address` to get accurate client IPs from forwarded headers.
**Prevention:** Enforce usage of `secrets.compare_digest` for secrets and `get_remote_address` for audit logging across the API.
