# 10. AUTHENTICATION BYPASS

**OWASP Category:** A07:2021 — Identification and Authentication Failures
**PortSwigger Lab:** Authentication
**CWE:** CWE-287

---

## The Vulnerable Code

```python
# VULNERABLE — Broken authentication logic
# views.py

def login(request):
    username = request.POST.get('username', '')
    password = request.POST.get('password', '')

    # Problem 1: No brute force protection
    # Problem 2: Different error messages leak valid usernames
    # Problem 3: Timing side-channel

    try:
        user = User.objects.get(username=username)
    except User.DoesNotExist:
        return JsonResponse(
            {'error': 'User not found'},  # Reveals username doesn't exist
            status=401
        )

    # Problem 4: Direct string comparison — timing attack
    if user.password_hash != hash_password(password):
        return JsonResponse(
            {'error': 'Incorrect password'},  # Reveals password is wrong
            status=401
        )

    # Problem 5: Session fixation — no new session ID
    request.session['user_id'] = user.id
    return JsonResponse({'status': 'logged in'})
```

```python
# VULNERABLE — Password reset with predictable token
import random

def forgot_password(request):
    email = request.POST.get('email')
    user = User.objects.get(email=email)

    # Problem: random.randint is NOT cryptographically secure
    token = random.randint(100000, 999999)

    PasswordReset.objects.create(
        user=user,
        token=str(token),
        # Problem: No expiry
    )

    send_reset_email(email, token)
```

**What an attacker does:**

```
# 1. Username enumeration via different error messages
POST /login  username=admin&password=wrong  → "Incorrect password" (user exists!)
POST /login  username=fake&password=wrong   → "User not found" (user doesn't exist)

# 2. Username enumeration via timing
# "User not found" returns in 2ms (no hash comparison)
# "Incorrect password" returns in 150ms (hash comparison happened)

# 3. Brute force — no rate limiting
for password in wordlist:
    POST /login username=admin&password={password}

# 4. Password reset token prediction
# random.randint(100000, 999999) = only 900,000 possibilities
# Brute force all tokens in minutes

# 5. Session fixation
# Attacker sets session ID in victim's browser before login
# After victim logs in, attacker uses same session ID
```

---

## Fix — Secure Authentication Implementation

```python
# FIXED — Secure login with rate limiting, constant-time comparison

import secrets
import hmac
from django.contrib.auth import authenticate, login
from django_ratelimit.decorators import ratelimit

@ratelimit(key='ip', rate='5/m', method='POST', block=True)
@ratelimit(key='post:username', rate='10/h', method='POST', block=True)
def login_view(request):
    username = request.POST.get('username', '')
    password = request.POST.get('password', '')

    # authenticate() uses constant-time comparison internally
    # and returns None for both invalid username AND wrong password
    user = authenticate(request, username=username, password=password)

    if user is None:
        # Generic message — doesn't reveal which field is wrong
        return JsonResponse(
            {'error': 'Invalid credentials'},
            status=401
        )

    # Rotate session ID to prevent session fixation
    request.session.cycle_key()

    login(request, user)  # Django's login handles session securely
    return JsonResponse({'status': 'logged in'})


# FIXED — Secure password reset

import secrets
from datetime import timedelta
from django.utils import timezone

def forgot_password(request):
    email = request.POST.get('email')

    # Always return success — don't reveal if email exists
    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        # Return same response — no enumeration
        return JsonResponse({'status': 'If that email exists, a reset link was sent.'})

    # Cryptographically secure token
    token = secrets.token_urlsafe(32)

    PasswordReset.objects.create(
        user=user,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=timezone.now() + timedelta(hours=1),  # Expires in 1 hour
    )

    send_reset_email(email, token)
    return JsonResponse({'status': 'If that email exists, a reset link was sent.'})
```

**Source Code Review Checklist for Authentication:**

```
☐ Check for different error messages on login failure (username vs password)
☐ Check for rate limiting on login and password reset endpoints
☐ Verify password hashing uses bcrypt, scrypt, or argon2
☐ Check for constant-time comparison (hmac.compare_digest)
☐ Verify session rotation after login (session fixation)
☐ Check password reset token entropy (secrets module, not random)
☐ Verify password reset tokens expire
☐ Check for MFA bypass logic flaws
☐ Look for "remember me" token security
```
