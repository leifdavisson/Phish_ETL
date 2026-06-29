## 2026-06-29 - Fixed test_sql_injection_protection 405 Method Not Allowed
**Vulnerability:** Not a direct application vulnerability, but a security test misconfiguration.
**Learning:** `test_sql_injection_protection` targeting `/api/indicator/{indicator_id}` used a `GET` request, failing with a 405 because the endpoint only allows `DELETE` requests.
**Prevention:** Ensure test definitions use HTTP methods corresponding to endpoint declarations in FastAPI routing to ensure accurate testing.

## 2026-06-29 - Rate Limit State Flakiness in Tests
**Vulnerability:** Rate limiting testing side-effects causing test failures.
**Learning:** `test_login_rate_limiting` deliberately triggers rate limit constraints. This test exhausted rate limits for subsequent tests using the `/api/login` route.
**Prevention:** Order destructive or rate-limit testing last in test modules, or introduce state cleanup to prevent false positive test failures on protected endpoints.
