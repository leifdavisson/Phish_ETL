## 2026-07-14 - Timing Attacks in Authentication and Non-ASCII inputs

**Vulnerability:**
The `verify_admin` and `login` endpoints used standard `==` string comparison to evaluate sensitive tokens and passwords. Standard string comparison returns `False` immediately upon the first mismatched character. This introduces a timing attack vulnerability, where an attacker could theoretically deduce characters of a password or token by measuring response times.

**Learning:**
I must use `secrets.compare_digest` to perform constant-time comparisons when validating passwords and tokens. However, in Python, `secrets.compare_digest` requires both parameters to be either strictly ASCII strings or bytes. If a user maliciously or accidentally passes a non-ASCII string (like an emoji) into the login parameter, the function will raise a `TypeError` and crash the application with a 500 error instead of a secure 401.

**Prevention:**
To prevent timing attacks and `TypeError` crashes simultaneously, I must validate that inputs are strings (`isinstance(password, str)`), and then explicitly encode both the user input and the true secret to utf-8 (e.g. `.encode('utf-8')`) before passing them to `secrets.compare_digest()`.
