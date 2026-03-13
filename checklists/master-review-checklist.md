# Master Source Code Security Review Checklist

Use this checklist when reviewing any codebase. Each item maps to a specific vulnerability class documented in this repo.

---

## Injection Flaws

- [ ] **SQLi** — String concatenation (`+`, `%`, `f""`, `.format()`) near SQL keywords (`SELECT`, `INSERT`, `UPDATE`, `DELETE`)
- [ ] **SQLi** — `.raw()`, `.extra()`, `.execute()` without parameterized arguments
- [ ] **SQLi** — `ORDER BY`, `GROUP BY` with user input (cannot be parameterized — must use allowlist)
- [ ] **SQLi** — `LIKE` clauses with unescaped `%` and `_` wildcards
- [ ] **SQLi** — `IN` clauses built by string concatenation
- [ ] **SQLi** — Second-order injection — data stored safely but used unsafely in a later query
- [ ] **XSS** — `|safe`, `mark_safe()`, `SafeString` in Django templates
- [ ] **XSS** — `{% autoescape off %}` blocks
- [ ] **XSS** — `innerHTML`, `outerHTML`, `document.write()` in JavaScript
- [ ] **XSS** — `.html()`, `.append()` with user data in jQuery
- [ ] **XSS** — `eval()`, `setTimeout(string)`, `new Function(string)`
- [ ] **XSS** — `v-html` in Vue.js, `dangerouslySetInnerHTML` in React
- [ ] **XSS** — Missing Content Security Policy (CSP) headers
- [ ] **XSS** — User input inside `<script>` blocks, even with encoding
- [ ] **XSS** — `href`/`src` attributes accepting `javascript:` protocol
- [ ] **CMDi** — `os.system()`, `os.popen()`, `subprocess.run(shell=True)` in Python
- [ ] **CMDi** — `exec()`, `execSync()`, `child_process` in Node.js
- [ ] **CMDi** — `Runtime.exec()` in Java
- [ ] **SSTI** — User input in template source (not template data) — `render_template_string(f"...")`, `Template(f"...")`
- [ ] **XXE** — XML parsers without disabled external entities (`resolve_entities`, `setFeature`, `disallow-doctype-decl`)
- [ ] **XXE** — XSLT processing (also vulnerable to XXE)
- [ ] **XXE** — `Content-Type: text/xml` accepted on any endpoint
- [ ] **LDAPi** — String concatenation in LDAP filters
- [ ] **NoSQLi** — MongoDB query operators (`$gt`, `$ne`, `$regex`) from user input without type checking
- [ ] **Prototype Pollution** — Recursive merge/extend functions without `__proto__`/`constructor`/`prototype` key filtering

---

## Authentication & Session Management

- [ ] Different error messages for username vs. password failure (user enumeration)
- [ ] No rate limiting on login, password reset, or OTP endpoints
- [ ] Weak password hashing (MD5, SHA1, unsalted SHA256)
- [ ] Predictable password reset tokens (`random.randint` instead of `secrets.token_urlsafe`)
- [ ] No session rotation after login (session fixation — `request.session.cycle_key()`)
- [ ] **JWT** — Algorithm not pinned (accepts both `HS256` and `RS256`)
- [ ] **JWT** — `none` algorithm accepted
- [ ] **JWT** — Weak/hardcoded signing secret
- [ ] **JWT** — No token expiration enforcement
- [ ] **JWT** — JWK/JKU header values not validated against allowlist
- [ ] Cookies missing `Secure`, `HttpOnly`, `SameSite` flags

---

## Access Control

- [ ] **IDOR/BOLA** — Direct object references without ownership check (`Order.objects.get(id=order_id)` without user filter)
- [ ] Missing function-level access control — no `@role_required` or equivalent on admin endpoints
- [ ] Client-side role checks instead of server-side enforcement (role stored in cookie/localStorage)
- [ ] **CORS** — `Access-Control-Allow-Origin` reflects any origin or uses wildcard with credentials
- [ ] **CORS** — Origin validation uses substring/regex instead of exact match
- [ ] **CSRF** — `@csrf_exempt` on state-changing endpoints
- [ ] **CSRF** — `csrf().disable()` in Spring Security configuration
- [ ] **CSRF** — State-changing operations on GET endpoints
- [ ] **Clickjacking** — Missing `X-Frame-Options` / `Content-Security-Policy: frame-ancestors` headers
- [ ] **Open Redirect** — Unvalidated redirect target from user input

---

## Data Protection

- [ ] Sensitive data (PII, tokens, passwords) in URLs, logs, or error messages
- [ ] Hardcoded secrets/keys/passwords in source code
- [ ] ECB mode or other weak encryption algorithms/modes
- [ ] PII in API responses without need-to-know basis
- [ ] `fields = '__all__'` in serializers (auto-exposes new model fields)
- [ ] Missing TLS enforcement / HTTP endpoints for sensitive data
- [ ] `DEBUG = True` in production Django settings
- [ ] Default/weak `SECRET_KEY`

---

## File & Request Handling

- [ ] **File Upload** — No file type validation by magic bytes (only checks extension or Content-Type)
- [ ] **File Upload** — User-controlled filename used for storage (path traversal risk)
- [ ] **File Upload** — Files stored inside web-accessible directory
- [ ] **File Upload** — No file size limits
- [ ] **File Upload** — SVG/HTML uploads accepted (stored XSS)
- [ ] **File Upload** — No image re-encoding to strip embedded payloads
- [ ] **Path Traversal** — User input in file paths without `resolve()` + `startswith()` check
- [ ] **SSRF** — User-controlled URLs in server-side HTTP requests (`requests.get()`, `urllib.urlopen()`, `fetch()`)
- [ ] **SSRF** — No blocking of internal IPs (127.0.0.1, 169.254.x.x, 10.x.x.x, 172.16-31.x.x, 192.168.x.x)
- [ ] **SSRF** — `allow_redirects=True` on outbound requests (redirect-based bypass)
- [ ] **Deserialization** — `pickle.loads()`, `pickle.load()` with untrusted input
- [ ] **Deserialization** — `yaml.load()` without `Loader=yaml.SafeLoader`
- [ ] **Deserialization** — `ObjectInputStream.readObject()` without class allowlist
- [ ] **Deserialization** — `unserialize()` in PHP, `Marshal.load()` in Ruby
- [ ] **Smuggling** — Ambiguous Content-Length / Transfer-Encoding handling between proxy and backend

---

## Server Configuration

- [ ] `DEBUG = True` in production
- [ ] Default credentials on admin panels or databases
- [ ] `.git`, `.env`, `.bak`, backup files accessible from web root
- [ ] Directory listing enabled
- [ ] Missing security headers: HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy
- [ ] Verbose error messages exposing stack traces and internal paths
- [ ] Host header used for URL generation in password resets or emails
- [ ] Unnecessary HTTP methods enabled (TRACE, OPTIONS on sensitive endpoints)
- [ ] Server version headers exposed (`Server: Apache/2.4.41`)

---

## Race Conditions

- [ ] Check-then-act patterns on shared resources without database locking
- [ ] Balance/inventory checks followed by separate update queries (no `transaction.atomic()`)
- [ ] Missing `select_for_update()` on contested rows
- [ ] Coupon/voucher redemption without idempotency keys
- [ ] Payment endpoints without idempotency enforcement

---

## How to Use This Checklist

1. **Before starting:** Identify the tech stack (language, framework, database, web server)
2. **Grep-based pass:** Use the search patterns above to find potential issues programmatically
3. **Manual review pass:** Walk through authentication, authorization, and data flow paths
4. **Configuration audit:** Check deployment configs, headers, and secrets management
5. **Report:** Document findings with severity, CWE reference, and remediation guidance
