# 20. RACE CONDITIONS (TOCTOU)

**OWASP Category:** A04:2021 — Insecure Design
**PortSwigger Lab:** Race conditions
**CWE:** CWE-367

---

## The Vulnerable Code

```python
# VULNERABLE — Time-of-check to time-of-use (TOCTOU) in coupon redemption

def apply_coupon(request):
    coupon_code = request.POST.get('code')
    order_id = request.POST.get('order_id')

    coupon = Coupon.objects.get(code=coupon_code)

    # CHECK: Is coupon still available?
    if coupon.used:
        return JsonResponse({'error': 'Already used'}, status=400)

    # USE: Apply discount
    order = Order.objects.get(id=order_id)
    order.discount = coupon.discount_amount
    order.save()

    # MARK: Mark coupon as used
    coupon.used = True
    coupon.save()

    return JsonResponse({'status': 'Coupon applied'})

    # Race window between CHECK and MARK:
    # Thread 1: checks coupon.used → False
    # Thread 2: checks coupon.used → False (hasn't been marked yet)
    # Thread 1: applies discount, marks used
    # Thread 2: applies discount again (double-spend!)
```

```python
# VULNERABLE — Bank transfer without locking

def transfer(request):
    amount = int(request.POST.get('amount'))
    to_account = request.POST.get('to')

    sender = Account.objects.get(user=request.user)

    # CHECK: Sufficient balance?
    if sender.balance >= amount:
        # Race window — two transfers at the same time
        sender.balance -= amount
        sender.save()

        receiver = Account.objects.get(id=to_account)
        receiver.balance += amount
        receiver.save()

    return JsonResponse({'status': 'transferred'})
```

---

## Fix — Database-Level Locking

```python
# FIXED — Atomic transaction with SELECT FOR UPDATE

from django.db import transaction

def apply_coupon(request):
    coupon_code = request.POST.get('code')
    order_id = request.POST.get('order_id')

    with transaction.atomic():
        # select_for_update() acquires a row-level lock
        # Other transactions WAIT until this one commits
        coupon = Coupon.objects.select_for_update().get(
            code=coupon_code
        )

        if coupon.used:
            return JsonResponse({'error': 'Already used'}, status=400)

        order = Order.objects.select_for_update().get(id=order_id)
        order.discount = coupon.discount_amount
        order.save()

        coupon.used = True
        coupon.save()

    # Lock released when transaction commits
    return JsonResponse({'status': 'Coupon applied'})


# FIXED — Atomic balance update (no race possible)

def transfer(request):
    amount = int(request.POST.get('amount'))
    to_account_id = request.POST.get('to')

    with transaction.atomic():
        # Lock sender's row
        sender = Account.objects.select_for_update().get(
            user=request.user
        )

        if sender.balance < amount:
            return JsonResponse({'error': 'Insufficient'}, status=400)

        # Atomic update — race condition impossible
        # F() expressions update at the database level
        Account.objects.filter(user=request.user).update(
            balance=F('balance') - amount
        )
        Account.objects.filter(id=to_account_id).update(
            balance=F('balance') + amount
        )

    return JsonResponse({'status': 'transferred'})
```

**Source Code Review Checklist for Race Conditions:**

```
☐ Search for check-then-act patterns on shared resources
☐ Look for balance/inventory checks followed by separate updates
☐ Check for coupon/voucher redemption without locking
☐ Verify transaction.atomic() or equivalent is used
☐ Check for select_for_update() on contested rows
☐ Look for file operations without locking (flock)
☐ Check for rate-limit bypasses via concurrent requests
☐ Verify idempotency keys on payment endpoints
```
