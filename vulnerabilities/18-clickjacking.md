# 18. CLICKJACKING

**OWASP Category:** Part of A01:2021 — Broken Access Control
**PortSwigger Lab:** Clickjacking
**CWE:** CWE-1021

---

## The Vulnerable Code / Configuration

```
# VULNERABLE — No framing protection
# The application can be loaded in an iframe on any page

# Missing headers:
# X-Frame-Options: not set
# Content-Security-Policy frame-ancestors: not set
```

**What an attacker does:**

```html
<!-- Attacker page: "Click here to win a prize!" -->
<html>
<body>
<style>
    #target-frame {
        position: absolute;
        opacity: 0;  /* Invisible iframe */
        width: 500px;
        height: 500px;
        z-index: 2;  /* On top of the decoy */
    }
    #decoy {
        position: absolute;
        z-index: 1;
    }
</style>

<!-- Decoy content the victim sees -->
<div id="decoy">
    <h1>Congratulations! Click to claim your prize!</h1>
    <button style="font-size: 24px;">CLAIM PRIZE</button>
</div>

<!-- Invisible iframe positioned so the "Delete Account"
     button overlaps exactly with the "CLAIM PRIZE" button -->
<iframe id="target-frame"
        src="https://target.com/settings/account">
</iframe>
</body>
</html>
```

---

## Fix — Frame Protection Headers

```python
# FIXED — Django settings.py

# Option 1: X-Frame-Options (legacy but widely supported)
X_FRAME_OPTIONS = 'DENY'        # Never allow framing
# Or: X_FRAME_OPTIONS = 'SAMEORIGIN'  # Only same-origin framing

# Option 2: CSP frame-ancestors (modern, more flexible)
# In middleware or response:
response['Content-Security-Policy'] = "frame-ancestors 'none'"
# Or: "frame-ancestors 'self' https://trusted-partner.com"
```

```nginx
# Nginx — Set for all responses
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "frame-ancestors 'none'" always;
```
