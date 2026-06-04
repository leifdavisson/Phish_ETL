## 2026-06-04 - Fix missing client host in test requests
**Vulnerability:** When using FastAPI's TestClient without passing client information, `request.client` is `None`. Accessing `request.client.host` directly crashed the endpoint. Also if `request.client` is missing in production due to a misconfigured proxy, it leads to a 500 internal server error.
**Learning:** Always provide a fallback for `request.client.host` like `request.client.host if request.client else '127.0.0.1'`. Or check `X-Forwarded-For`.
**Prevention:** Use defensive programming when accessing request properties that could be `None` depending on ASGI server or proxy behavior.
