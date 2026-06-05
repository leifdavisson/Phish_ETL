## 2026-06-05 - [Timing Attack in Auth & IP Spoofing in Audit]
**Vulnerability:** Found string comparison (`==` and `!=`) for tokens and passwords in `backend/main.py`. Also found that logging logic uses `request.client.host` which can be spoofed in proxy setups, bypassing rate limiting.
**Learning:** `==` allows timing attacks. String comparison length exposes secret strings. Additionally, relying on `request.client.host` directly behind Caddy is bad as `slowapi` depends on `get_remote_address` which extracts real IPs from forwarded headers properly.
**Prevention:** Always use `secrets.compare_digest` for secret strings. For logs or rate limits behind proxy, use a reliable method like `get_remote_address` to avoid IP spoofing and logging empty clients.
