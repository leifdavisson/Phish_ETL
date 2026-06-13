## 2026-06-13 - Timing Attack via Simple String Comparison and TestClient Crashes

**Vulnerability:**
The application was using standard `==` and `!=` operators for sensitive string comparisons (checking passwords and bearer tokens), exposing it to timing attacks where attackers could guess secrets character by character. Furthermore, using `request.client.host` failed to account for reverse proxies (IP spoofing) and resulted in crashes in TestClient (`AttributeError`) because `request.client` evaluates to `None`. Finally, directly passing unvalidated JSON data to `secrets.compare_digest` would result in a `TypeError` (e.g. integer vs string) generating a 500 server error instead of a secure 401.

**Learning:**
String comparisons for secrets halt at the first differing character, leaking the length of the matched prefix. Relying on `request.client.host` does not fetch headers such as `X-Forwarded-For` typically inserted by a reverse proxy and returns `None` during testing. Unchecked types passed to strict standard library functions can be coerced into an internal server error.

**Prevention:**
Always strictly check types (e.g., `isinstance(val, str)`) before using `secrets.compare_digest` to perform constant-time comparisons for sensitive secrets. For IP fetching, always use `slowapi.util.get_remote_address(request)` to properly interpret reverse-proxy headers and ensure compatibility in TestClient environments.
