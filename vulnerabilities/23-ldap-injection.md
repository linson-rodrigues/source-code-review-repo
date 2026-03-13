# 23. LDAP INJECTION

**OWASP Category:** A03:2021 — Injection
**CWE:** CWE-90

---

## The Vulnerable Code

```python
# VULNERABLE — LDAP query with user input concatenation

import ldap

def authenticate(username, password):
    conn = ldap.initialize('ldap://corp-dc.example.com')

    # User input directly in LDAP filter
    search_filter = f"(&(uid={username})(userPassword={password}))"

    result = conn.search_s(
        'dc=example,dc=com',
        ldap.SCOPE_SUBTREE,
        search_filter
    )

    return len(result) > 0
```

**What an attacker does:**

```
# Authentication bypass
username: *)(uid=*))(|(uid=*
password: anything

Filter becomes:
(&(uid=*)(uid=*))(|(uid=*)(userPassword=anything))
# Always matches — returns all users

# Simpler bypass:
username: admin)(|(&
password: a)

# LDAP wildcard enumeration:
username: a*    → Check if any username starts with 'a'
username: ad*   → Narrow to 'ad...'
username: adm*  → Getting closer...
```

---

## Fix — LDAP Escaping + Bind Authentication

```python
# FIXED — Use LDAP bind for authentication (not search filter)

import ldap
from ldap.filter import escape_filter_chars

def authenticate(username, password):
    # Step 1: Escape special LDAP characters
    safe_username = escape_filter_chars(username)

    conn = ldap.initialize('ldap://corp-dc.example.com')

    # Step 2: Search for user DN (with escaped input)
    search_filter = f"(uid={safe_username})"

    result = conn.search_s(
        'dc=example,dc=com',
        ldap.SCOPE_SUBTREE,
        search_filter,
        ['dn']  # Only retrieve DN
    )

    if not result:
        return False

    user_dn = result[0][0]

    # Step 3: Authenticate via LDAP bind (not filter comparison)
    try:
        conn.simple_bind_s(user_dn, password)
        return True
    except ldap.INVALID_CREDENTIALS:
        return False
    finally:
        conn.unbind_s()
```
