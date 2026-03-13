# 16. JWT ATTACKS

**OWASP Category:** A02:2021 — Cryptographic Failures
**PortSwigger Lab:** JWT attacks
**CWE:** CWE-345

---

## The Vulnerable Code

```python
# VULNERABLE — JWT implementation with common flaws
import jwt

SECRET_KEY = 'weak-secret'  # Problem 1: Weak secret

def verify_token(request):
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    # Problem 2: Accepts 'none' algorithm
    # Problem 3: No algorithm pinning
    payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256', 'none'])

    return payload


# VULNERABLE — Algorithm confusion (RS256 → HS256)
# Server expects RS256 (asymmetric) but accepts HS256 (symmetric)
# Attacker uses the PUBLIC KEY as the HMAC secret

PUBLIC_KEY = open('public.pem').read()

def verify_token_v2(request):
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    # If server accepts both algorithms:
    payload = jwt.decode(
        token, PUBLIC_KEY,
        algorithms=['RS256', 'HS256']  # VULNERABLE — accepts HS256
    )
    return payload
```

**What an attacker does:**

```python
# 1. 'none' algorithm attack
import jwt

# Forge token with no signature
forged = jwt.encode(
    {'sub': 'admin', 'role': 'admin'},
    key='',
    algorithm='none'
)
# Token: eyJ...  (no signature portion)
# Server accepts it because algorithms=['HS256', 'none']

# 2. Weak secret brute force
# hashcat -a 0 -m 16500 jwt.txt /usr/share/wordlists/rockyou.txt
# If secret is 'password123' — cracked in seconds

# 3. Algorithm confusion (RS256 → HS256)
# Attacker gets public key (often in /jwks.json or /.well-known/)
public_key = open('server_public.pem').read()

forged = jwt.encode(
    {'sub': 'admin', 'role': 'admin'},
    key=public_key,  # Use PUBLIC key as HMAC secret
    algorithm='HS256'
)
# Server uses public_key for verification
# HS256 verification: HMAC(payload, public_key) — matches!

# 4. JWK header injection
# Attacker embeds their own public key in the JWT header
# Server trusts the key from the header to verify the signature
```

---

## Fix — Secure JWT Implementation

```python
# FIXED — Secure JWT handling

import jwt
from datetime import datetime, timedelta
import os

SECRET_KEY = os.environ['JWT_SECRET_KEY']  # Strong, from environment

def create_token(user):
    payload = {
        'sub': str(user.id),
        'role': user.role,
        'iat': datetime.utcnow(),
        'exp': datetime.utcnow() + timedelta(hours=1),  # Short expiry
        'jti': secrets.token_hex(16),  # Unique token ID (for revocation)
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm='HS256'  # Single algorithm, not a list
    )

def verify_token(request):
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=['HS256'],  # PINNED — only accept HS256
            options={
                'require': ['exp', 'sub', 'iat'],  # Required claims
                'verify_exp': True,
            }
        )
        return payload

    except jwt.ExpiredSignatureError:
        return JsonResponse({'error': 'Token expired'}, status=401)
    except jwt.InvalidTokenError:
        return JsonResponse({'error': 'Invalid token'}, status=401)


# For RS256 (asymmetric) — NEVER accept HS256 as alternative
PRIVATE_KEY = open(os.environ['JWT_PRIVATE_KEY_PATH']).read()
PUBLIC_KEY = open(os.environ['JWT_PUBLIC_KEY_PATH']).read()

def create_token_asymmetric(user):
    return jwt.encode(payload, PRIVATE_KEY, algorithm='RS256')

def verify_token_asymmetric(token):
    return jwt.decode(
        token, PUBLIC_KEY,
        algorithms=['RS256']  # ONLY RS256 — never HS256
    )
```

**Source Code Review Checklist for JWT:**

```
☐ Check algorithms parameter — must be pinned to ONE algorithm
☐ Verify 'none' is not in accepted algorithms
☐ Check secret key strength (256+ bits of entropy)
☐ Verify secret key is not hardcoded
☐ Check for algorithm confusion (RS256 + HS256 both accepted)
☐ Verify token expiration is set and enforced
☐ Check if JWK/JKU header values are validated against allowlist
☐ Look for token revocation mechanism (jti claim + blacklist)
☐ Verify tokens are not stored in localStorage (XSS risk)
```
