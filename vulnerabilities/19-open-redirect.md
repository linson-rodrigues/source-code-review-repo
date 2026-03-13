# 19. OPEN REDIRECT

**OWASP Category:** Part of A01:2021 — Broken Access Control
**PortSwigger Lab:** Open redirect
**CWE:** CWE-601

---

## The Vulnerable Code

```python
# VULNERABLE — Unvalidated redirect target

from django.shortcuts import redirect

def login_redirect(request):
    next_url = request.GET.get('next', '/')

    # After login, redirect to next_url
    # Problem: Attacker controls next_url
    return redirect(next_url)
```

**What an attacker does:**

```
# Phishing — redirect to attacker's fake login page
https://shop.example.com/login?next=https://evil.com/fake-login

# With URL encoding
https://shop.example.com/login?next=https%3A%2F%2Fevil.com

# Bypass with @ symbol
https://shop.example.com/login?next=https://shop.example.com@evil.com

# Bypass with backslash
https://shop.example.com/login?next=https://evil.com\@shop.example.com

# Protocol-relative
https://shop.example.com/login?next=//evil.com
```

---

## Fix — Validate Redirect Target

```python
# FIXED — Only allow relative paths or allowlisted domains

from urllib.parse import urlparse

ALLOWED_REDIRECT_HOSTS = {'shop.example.com', 'admin.example.com'}

def safe_redirect(request):
    next_url = request.GET.get('next', '/')

    parsed = urlparse(next_url)

    # Allow relative paths (no scheme, no hostname)
    if not parsed.scheme and not parsed.netloc:
        # Additional check: must start with /
        if next_url.startswith('/') and not next_url.startswith('//'):
            return redirect(next_url)

    # Allow absolute URLs to trusted domains only
    if parsed.hostname in ALLOWED_REDIRECT_HOSTS:
        if parsed.scheme in ('https',):
            return redirect(next_url)

    # Default: redirect to home
    return redirect('/')
```
