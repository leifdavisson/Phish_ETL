## 2026-06-08 - [Proxy IP Spoofing & Audit Trail Vulnerability]
**Vulnerability:** Used `request.client.host` to extract the IP address of users for audit logging (`models.AdminLoginLog` and `models.FeedAccessLog`).
**Learning:** When deployed behind a reverse proxy (like Caddy, Nginx, or AWS ALB), `request.client.host` logs the proxy's IP instead of the actual client. This completely breaks the audit trail, hiding attacker IPs, and allows potential IP spoofing if an attacker provides custom headers that are incorrectly handled or not handled at all.
**Prevention:** Always use a proxy-aware method, such as `slowapi.util.get_remote_address(request)`, to accurately fetch client IP addresses from X-Forwarded-For or related headers securely.
