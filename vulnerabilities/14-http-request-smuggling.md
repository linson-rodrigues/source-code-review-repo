# 14. HTTP REQUEST SMUGGLING

**OWASP Category:** Part of A05:2021 — Security Misconfiguration
**PortSwigger Lab:** HTTP request smuggling
**CWE:** CWE-444

---

## The Vulnerable Code / Configuration

```
# HTTP Request Smuggling exploits differences in how
# front-end (reverse proxy) and back-end servers
# parse Content-Length and Transfer-Encoding headers.

# VULNERABLE — Nginx forwards ambiguous requests to backend
# nginx.conf

upstream backend {
    server app-server:8080;
}

server {
    location / {
        proxy_pass http://backend;
        # Problem: Nginx and backend may disagree on
        # Content-Length vs Transfer-Encoding priority
    }
}
```

**What an attacker does:**

```
# CL.TE Smuggling (Front-end uses Content-Length, Back-end uses Transfer-Encoding)

POST / HTTP/1.1
Host: vulnerable.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED

# The front-end sees Content-Length: 13, forwards 13 bytes
# The back-end sees Transfer-Encoding: chunked, reads until "0\r\n"
# "SMUGGLED" is left in the buffer, prepended to the NEXT request

# Weaponized — Poison another user's request:
POST / HTTP/1.1
Host: vulnerable.com
Content-Length: 70
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: vulnerable.com
X-Ignore: X

# The next user's request gets prepended with GET /admin
# effectively making THEM request the admin page
```

---

## Fix — Normalize HTTP Parsing

```nginx
# FIXED — Nginx configuration

# Reject ambiguous requests
proxy_http_version 1.1;  # Use HTTP/1.1 to backend

# Normalize Transfer-Encoding
proxy_set_header Transfer-Encoding $http_transfer_encoding;

# Better: Use HTTP/2 end-to-end (not vulnerable to classic smuggling)

# Reject requests with both Content-Length and Transfer-Encoding
# (requires custom Lua or WAF rule)
```

```python
# Application-level defense — Reject ambiguous requests

class AntiSmugglingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Reject requests with both CL and TE
        has_cl = 'CONTENT_LENGTH' in request.META
        has_te = request.META.get('HTTP_TRANSFER_ENCODING', '')

        if has_cl and has_te:
            return JsonResponse(
                {'error': 'Ambiguous request'},
                status=400
            )

        return self.get_response(request)
```
