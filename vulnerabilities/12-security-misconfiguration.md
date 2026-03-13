# 12. SECURITY MISCONFIGURATION

**OWASP Category:** A05:2021 — Security Misconfiguration
**PortSwigger Lab:** Information disclosure
**CWE:** CWE-16

---

## The Vulnerable Code

```python
# VULNERABLE — Django settings.py in production

DEBUG = True  # Shows full stack traces with source code
ALLOWED_HOSTS = ['*']  # Accepts any Host header
SECRET_KEY = 'django-insecure-abc123'  # Default/weak key

# Exposes debug toolbar
INSTALLED_APPS = [
    'debug_toolbar',  # Should not be in production
]

# Missing security headers
# No SECURE_HSTS_SECONDS
# No SECURE_CONTENT_TYPE_NOSNIFF
# No SESSION_COOKIE_SECURE
```

```yaml
# VULNERABLE — Exposed .git directory on web server
# /.git/config is publicly accessible
# Attacker runs: git-dumper http://target.com/.git/ ./dumped_repo
# Gets entire source code including secrets

# VULNERABLE — Default credentials
# /admin using admin:admin
# /phpmyadmin using root: (empty password)
# MongoDB without auth on port 27017
```

---

## Fix — Hardened Configuration

```python
# FIXED — Production Django settings

import os

DEBUG = False
ALLOWED_HOSTS = ['shop.example.com']
SECRET_KEY = os.environ['DJANGO_SECRET_KEY']  # From environment variable

# Security headers
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True
X_FRAME_OPTIONS = 'DENY'
SECURE_SSL_REDIRECT = True

# Cookie security
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True

# Remove debug apps in production
INSTALLED_APPS = [
    app for app in INSTALLED_APPS
    if app != 'debug_toolbar'
]
```

```nginx
# Nginx — Block sensitive files and directories

# Block .git, .env, .svn, etc.
location ~ /\. {
    deny all;
    return 404;
}

# Block backup files
location ~ \.(bak|old|orig|save|swp|dist)$ {
    deny all;
}

# Security headers
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;

# Hide server version
server_tokens off;
```

**Source Code Review Checklist for Security Misconfiguration:**

```
☐ DEBUG = True in production
☐ Default/weak SECRET_KEY
☐ ALLOWED_HOSTS = ['*']
☐ Missing security headers (HSTS, X-Content-Type-Options, X-Frame-Options)
☐ Verbose error messages in production
☐ Default credentials on admin panels or databases
☐ .git, .env, backup files accessible from web root
☐ Directory listing enabled
☐ Unnecessary HTTP methods enabled (TRACE, OPTIONS)
☐ CORS with wildcard origin on authenticated endpoints
```
