# 13. CRYPTOGRAPHIC FAILURES

**OWASP Category:** A02:2021 — Cryptographic Failures
**CWE:** CWE-327, CWE-328, CWE-259

---

## The Vulnerable Code

```python
# VULNERABLE — Weak/broken cryptographic practices

import hashlib
import base64

# Problem 1: MD5 for passwords — fast, rainbow-table vulnerable
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

# Problem 2: No salt — identical passwords produce identical hashes
# Problem 3: SHA-256 without salt is still fast → brute-forceable
def hash_password_v2(password):
    return hashlib.sha256(password.encode()).hexdigest()

# Problem 4: Hardcoded encryption key
AES_KEY = b'my-super-secret-key-12345678'  # In source code

# Problem 5: ECB mode — identical plaintext blocks → identical ciphertext
from Crypto.Cipher import AES
cipher = AES.new(AES_KEY, AES.MODE_ECB)

# Problem 6: Sensitive data in URL (logged by proxies, browsers, referrers)
# https://example.com/api/users?ssn=123-45-6789

# Problem 7: HTTP instead of HTTPS for sensitive data
```

---

## Fix — Modern Cryptographic Practices

```python
# FIXED — Password hashing with bcrypt (slow by design)

import bcrypt

def hash_password(password):
    # bcrypt: auto-salted, configurable work factor
    # 12 rounds = ~250ms per hash → brute force impractical
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode(), salt)

def verify_password(password, stored_hash):
    return bcrypt.checkpw(password.encode(), stored_hash)

# Even better — Use Django's built-in (uses PBKDF2 by default)
# settings.py:
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',  # Best
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',
]


# FIXED — Encryption with proper algorithm and mode

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# Option 1: Fernet (AES-128-CBC + HMAC, easy to use correctly)
key = os.environ['FERNET_KEY']  # Generated via Fernet.generate_key()
f = Fernet(key)
encrypted = f.encrypt(plaintext.encode())
decrypted = f.decrypt(encrypted).decode()

# Option 2: AES-256-GCM (authenticated encryption)
key = os.environ['AES_KEY']  # 32 bytes from secrets.token_bytes(32)
nonce = os.urandom(12)  # MUST be unique per encryption
aesgcm = AESGCM(key)
ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
# GCM provides both confidentiality AND integrity
```

**Source Code Review Checklist for Cryptographic Failures:**

```
☐ Search for MD5, SHA1 used for passwords or security tokens
☐ Check for hardcoded keys, secrets, passwords in source code
☐ Verify passwords use bcrypt/argon2/PBKDF2 with salt
☐ Check for ECB mode — always use GCM or CBC with HMAC
☐ Verify sensitive data is encrypted at rest
☐ Check for HTTPS enforcement (no HTTP fallback)
☐ Look for sensitive data in URLs, logs, or error messages
☐ Verify random number generation uses secrets module (not random)
☐ Check TLS configuration (TLS 1.2+ only, no weak ciphers)
```
