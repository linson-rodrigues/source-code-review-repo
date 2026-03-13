# 3. CROSS-SITE REQUEST FORGERY (CSRF)

**OWASP Category:** Part of A01:2021 — Broken Access Control
**PortSwigger Lab:** CSRF
**CWE:** CWE-352

---

## The Vulnerable Code

```python
# VULNERABLE — State-changing endpoint with no CSRF protection
# views.py

from django.views.decorators.csrf import csrf_exempt

@csrf_exempt  # Developer disabled CSRF protection
def change_email(request):
    if request.method == 'POST':
        new_email = request.POST.get('email')
        request.user.email = new_email
        request.user.save()
        return JsonResponse({'status': 'Email updated'})
```

```java
// VULNERABLE — Spring Boot with CSRF disabled globally
// SecurityConfig.java

@Configuration
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .csrf().disable()  // CSRF disabled for entire application
            .authorizeRequests()
            .anyRequest().authenticated();
    }
}
```

**What an attacker does:**

```html
<!-- Attacker hosts this on evil.com -->
<!-- Victim visits evil.com while logged into target app -->

<!-- Auto-submitting form — fires on page load -->
<html>
<body onload="document.getElementById('csrf-form').submit()">
    <form id="csrf-form"
          action="https://shop.example.com/api/change-email"
          method="POST">
        <input type="hidden" name="email"
               value="attacker@evil.com">
    </form>
</body>
</html>

<!-- Result: Victim's email is changed to attacker@evil.com
     Attacker then uses "forgot password" to take over account -->

<!-- JSON-based CSRF using fetch (if no CORS check) -->
<script>
fetch('https://shop.example.com/api/change-email', {
    method: 'POST',
    credentials: 'include',  // Sends victim's cookies
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email: 'attacker@evil.com'})
});
</script>
```

---

## Fix — Tier 1: Synchronizer Token Pattern

```python
# FIXED — Django (CSRF enabled by default — don't @csrf_exempt)

# settings.py — Ensure middleware is present
MIDDLEWARE = [
    'django.middleware.csrf.CsrfViewMiddleware',  # Must be present
    # ...
]

# views.py — Remove @csrf_exempt
def change_email(request):
    if request.method == 'POST':
        # Django automatically validates csrf token
        # from the POST body or X-CSRFToken header
        new_email = request.POST.get('email')
        request.user.email = new_email
        request.user.save()
        return JsonResponse({'status': 'Email updated'})
```

```html
<!-- Template — Include CSRF token in forms -->
<form method="POST" action="/api/change-email">
    {% csrf_token %}
    <!-- Renders as: -->
    <!-- <input type="hidden" name="csrfmiddlewaretoken"
            value="a1b2c3d4e5f6..."> -->
    <input type="email" name="email">
    <button type="submit">Update Email</button>
</form>
```

```javascript
// AJAX requests — Include CSRF token in header

// Read token from cookie (Django sets csrftoken cookie)
function getCookie(name) {
    const value = document.cookie.match(
        '(^|;)\\s*' + name + '\\s*=\\s*([^;]+)'
    );
    return value ? value.pop() : '';
}

fetch('/api/change-email', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': getCookie('csrftoken')  // CSRF token in header
    },
    body: JSON.stringify({ email: 'new@example.com' })
});
```

---

## Fix — Tier 2: SameSite Cookies + Double Submit

```python
# settings.py — SameSite cookie configuration

SESSION_COOKIE_SAMESITE = 'Lax'    # Blocks cross-origin POST with cookies
SESSION_COOKIE_SECURE = True        # Only sent over HTTPS
SESSION_COOKIE_HTTPONLY = True       # Not accessible via JavaScript
CSRF_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True

# SameSite=Lax behavior:
# Same-site navigation (GET): Cookie IS sent ✓
# Cross-site form POST:       Cookie NOT sent ✗  ← Blocks CSRF
# Cross-site fetch/XHR:       Cookie NOT sent ✗  ← Blocks CSRF
# Cross-site top-level GET:   Cookie IS sent ✓   ← Still need CSRF tokens
```

**Source Code Review Checklist for CSRF:**

```
☐ Search for @csrf_exempt in Django views
☐ Search for csrf().disable() in Spring Security config
☐ Check if SameSite attribute is set on session cookies
☐ Verify CSRF tokens are present on ALL state-changing forms
☐ Check AJAX handlers for CSRF token inclusion
☐ Verify GET requests don't perform state changes
☐ Check for CORS misconfiguration that enables cross-origin POST
☐ Look for custom authentication that bypasses framework CSRF
```

---

### The Interview Answer — CSRF

> *"CSRF exploits the browser's automatic cookie-sending behavior — when a victim visits an attacker-controlled page, the attacker's page can trigger requests to the target application that carry the victim's session cookies. The synchronizer token pattern is the primary defense: a per-session or per-request token embedded in forms and AJAX headers that an attacker cannot predict or read cross-origin. SameSite=Lax on session cookies is the strongest defense-in-depth layer because the browser itself refuses to send cookies on cross-origin POST requests. During code review, the red flags are @csrf_exempt decorators, csrf().disable() configuration, state-changing GET endpoints, and AJAX calls that don't include the CSRF token header."*
