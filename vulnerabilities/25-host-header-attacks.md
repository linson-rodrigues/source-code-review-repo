# 25. HTTP HOST HEADER ATTACKS

**OWASP Category:** Part of A05:2021 — Security Misconfiguration
**PortSwigger Lab:** HTTP Host header attacks
**CWE:** CWE-644

---

## The Vulnerable Code

```python
# VULNERABLE — Host header used in password reset URL

def forgot_password(request):
    email = request.POST.get('email')
    user = User.objects.get(email=email)
    token = generate_reset_token(user)

    # Problem: Host header is attacker-controlled
    reset_url = f"https://{request.get_host()}/reset?token={token}"

    send_email(email, f"Reset your password: {reset_url}")
    return JsonResponse({'status': 'sent'})
```

**What an attacker does:**

```
# Password reset poisoning
POST /forgot-password HTTP/1.1
Host: evil.com                    ← Attacker controls this
Content-Type: application/x-www-form-urlencoded

email=victim@example.com

# Server generates reset URL using evil.com:
# https://evil.com/reset?token=abc123def456
# Victim clicks link → token sent to attacker's server

# Cache poisoning via Host header
GET / HTTP/1.1
Host: evil.com

# If response is cached with evil.com URLs,
# all subsequent users get poisoned content
```

---

## Fix — Strict Host Validation

```python
# FIXED — Never use Host header for security-sensitive URLs

# settings.py — Strict ALLOWED_HOSTS
ALLOWED_HOSTS = ['shop.example.com']  # Django validates Host header

# Use a configured domain, not the Host header
SITE_DOMAIN = 'https://shop.example.com'  # From settings/environment

def forgot_password(request):
    email = request.POST.get('email')

    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        return JsonResponse({'status': 'If that email exists, a link was sent.'})

    token = generate_reset_token(user)

    # Use configured domain — NOT request.get_host()
    reset_url = f"{SITE_DOMAIN}/reset?token={token}"

    send_email(email, f"Reset your password: {reset_url}")
    return JsonResponse({'status': 'If that email exists, a link was sent.'})
```
