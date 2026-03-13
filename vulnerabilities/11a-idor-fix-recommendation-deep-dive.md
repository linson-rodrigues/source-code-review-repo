# Fix Recommendation, Authorization Implementation & Secure Design Patterns

> **Context:** This document covers the specific IDOR vulnerability found during the ShopEasy client engagement — the fix recommendation, three implementation tiers for authorization, and the secure design patterns that prevent BOLA at scale.

---

## Question 1 — What Fix Did You Recommend?

### The Vulnerable Code — What Was There Before

```python
# VULNERABLE — No authorization check whatsoever
# views.py

from django.http import JsonResponse
from .models import Order

def order_detail(request, order_id):
    order = Order.objects.get(id=order_id)

    return JsonResponse({
        'order_id':    order.id,
        'customer':    order.customer.name,
        'address':     order.delivery_address,
        'phone':       order.phone_number,
        'items':       order.items,
        'card_last4':  order.payment_card_last4
    })
```

### The Immediate Fix — Level 1 (One-Off View Fix)

```python
# IMMEDIATE FIX — Authorization check in the view

from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from .models import Order

@login_required
def order_detail(request, order_id):
    try:
        order = Order.objects.get(id=order_id)
    except Order.DoesNotExist:
        return JsonResponse({'error': 'Not found'}, status=404)

    if order.customer_id != request.user.id:
        return JsonResponse({'error': 'Forbidden'}, status=403)

    return JsonResponse({
        'order_id':   order.id,
        'items':      order.items,
        'address':    order.delivery_address
    })
```

**Why this is still insufficient long-term:**

```
1. Only protects the GET endpoint
2. Developer must manually remember this pattern
3. No central enforcement — depends on human memory
4. PATCH, PUT, DELETE on same resource still unprotected
```

---

## Question 2 — Proper Authorization Implementation

### Tier 1 — Reusable Decorator

```python
# decorators.py — Write once, use everywhere

from functools import wraps
from django.http import JsonResponse
from .models import Order

def owns_order(view_func):
    @wraps(view_func)
    def wrapper(request, order_id, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({'error': 'Authentication required'}, status=401)

        try:
            order = Order.objects.get(id=order_id)
        except Order.DoesNotExist:
            return JsonResponse({'error': 'Not found'}, status=404)

        if order.customer_id != request.user.id:
            return JsonResponse({'error': 'Forbidden'}, status=403)

        request.order = order
        return view_func(request, order_id, *args, **kwargs)
    return wrapper

# views.py
@owns_order
def order_detail(request, order_id):
    return JsonResponse({'order_id': request.order.id, 'items': request.order.items})

@owns_order
def order_update(request, order_id):
    data = request.POST
    request.order.delivery_notes = data.get('delivery_notes')
    request.order.save()
    return JsonResponse({'status': 'updated'})

@owns_order
def order_delete(request, order_id):
    request.order.delete()
    return JsonResponse({'status': 'deleted'})
```

### Tier 2 — DRF Permission Class (Recommended)

```python
# permissions.py
from rest_framework.permissions import BasePermission

class IsOrderOwner(BasePermission):
    message = "You do not have permission to access this order."

    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated

    def has_object_permission(self, request, view, obj):
        return obj.customer_id == request.user.id

# views.py
class OrderViewSet(viewsets.ModelViewSet):
    serializer_class = OrderSerializer
    permission_classes = [IsAuthenticated, IsOrderOwner]

    def get_queryset(self):
        return Order.objects.filter(customer=self.request.user)
```

### Tier 3 — ORM Queryset Manager (Strongest)

```python
# managers.py
from django.db import models

class OrderManager(models.Manager):
    def for_user(self, user):
        if not user or not user.is_authenticated:
            return self.none()
        return self.filter(customer_id=user.id)

    def for_user_or_404(self, user, order_id):
        from django.http import Http404
        try:
            return self.for_user(user).get(id=order_id)
        except self.model.DoesNotExist:
            raise Http404("Order not found")

# models.py
class Order(models.Model):
    customer = models.ForeignKey('auth.User', on_delete=models.PROTECT)
    objects = OrderManager()

# views.py — Every view uses the safe manager
def order_detail(request, order_id):
    order = Order.objects.for_user_or_404(request.user, order_id)
    return JsonResponse({'order_id': order.id, 'items': order.items})
```

---

## Question 3 — Secure Design Patterns

### Pattern 1 — Object Level Authorization

```
NEVER:  fetch(resource_id)
ALWAYS: fetch(resource_id, owned_by=current_user)
```

### Pattern 2 — Principle of Least Privilege

```
Level 1 — API Response:    Return only fields the UI needs
Level 2 — Database Query:  SELECT only needed columns
Level 3 — Endpoint Design: Separate endpoints for sensitive operations
```

### Pattern 3 — Indirect Reference Map

Use opaque HMAC-based tokens instead of sequential database IDs.

### Pattern 4 — Defense in Depth

```
Layer 1: API Gateway (rate limit, auth, WAF)
Layer 2: DRF Permission Class (IsOrderOwner)
Layer 3: ORM Queryset Manager (WHERE customer_id filter)
Layer 4: Serializer (explicit field allowlist)
```

---

## The Interview Answer

> *"The immediate fix was adding an ownership check in the view — verify order.customer_id matches the session user ID before returning data. The architectural recommendation was the ORM queryset manager pattern — a for_user() method that appends a WHERE customer_id filter at the database level. This makes it structurally impossible to return another user's data regardless of what the view layer does. A DRF permission class called IsOrderOwner enforces the same check at the API layer, covering all HTTP methods through a single permission_classes declaration. The design pattern that prevents IDOR at scale is Object Level Authorization enforced at the data access layer, not as a conditional check in individual view functions. The difference between a remediation and a control is that a control cannot be forgotten."*
