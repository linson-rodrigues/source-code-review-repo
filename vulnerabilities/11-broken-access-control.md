# 11. BROKEN ACCESS CONTROL (IDOR / BOLA)

**OWASP Category:** A01:2021 — Broken Access Control
**PortSwigger Lab:** Access control vulnerabilities
**CWE:** CWE-639

*(Covered extensively in your existing document — adding complementary patterns here)*

---

## Additional Patterns — Horizontal & Vertical Privilege Escalation

```python
# VULNERABLE — Vertical privilege escalation
# Relies on client-side role check only

def admin_panel(request):
    # Problem: Only checks if user is logged in
    # Does NOT check if user is admin
    if not request.user.is_authenticated:
        return redirect('/login')

    users = User.objects.all()
    return render(request, 'admin/users.html', {'users': users})


# VULNERABLE — Role stored in modifiable location
def get_role(request):
    # Role from cookie — attacker can modify
    role = request.COOKIES.get('role', 'user')
    if role == 'admin':
        return admin_dashboard(request)
    return user_dashboard(request)


# VULNERABLE — Hidden admin endpoint with no auth
# urls.py
urlpatterns = [
    path('admin-panel-xyz/', admin_view),  # "Security through obscurity"
]
```

```python
# FIXED — Server-side role enforcement

from django.contrib.admin.views.decorators import staff_member_required
from functools import wraps

def role_required(*allowed_roles):
    """Decorator for role-based access control."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return JsonResponse({'error': 'Unauthorized'}, status=401)
            if request.user.role not in allowed_roles:
                return JsonResponse({'error': 'Forbidden'}, status=403)
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator

@role_required('admin', 'super_admin')
def admin_panel(request):
    users = User.objects.all()
    return render(request, 'admin/users.html', {'users': users})

@role_required('manager', 'admin')
def view_reports(request):
    reports = Report.objects.filter(department=request.user.department)
    return render(request, 'reports.html', {'reports': reports})
```
