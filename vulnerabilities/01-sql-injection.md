# SQL Injection (SQLi)

**OWASP Category:** A03:2021 — Injection
**PortSwigger Lab:** [SQL Injection](https://portswigger.net/web-security/sql-injection)
**CWE:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

---

## The Vulnerable Code — What You Find During Review

```python
# VULNERABLE — String concatenation in SQL query
# views.py (Django raw SQL)

from django.http import JsonResponse
from django.db import connection

def search_products(request):
    category = request.GET.get('category', '')

    # Problem 1: User input directly concatenated into SQL
    # Problem 2: No parameterized query
    # Problem 3: No input validation

    cursor = connection.cursor()
    cursor.execute(
        "SELECT id, name, price FROM products "
        "WHERE category = '" + category + "' "
        "AND released = 1"
    )
    rows = cursor.fetchall()

    return JsonResponse({'products': [
        {'id': r[0], 'name': r[1], 'price': r[2]}
        for r in rows
    ]})
```

```java
// VULNERABLE — Java / JDBC string concatenation
// ProductDAO.java

public List<Product> searchProducts(String category) {
    String query = "SELECT * FROM products WHERE category = '"
                   + category + "' AND released = 1";

    Statement stmt = connection.createStatement();
    ResultSet rs = stmt.executeQuery(query);
    // ...
}
```

```javascript
// VULNERABLE — Node.js / Express with raw MySQL
// routes/products.js

app.get('/api/products', (req, res) => {
    const category = req.query.category;

    const query = `SELECT * FROM products
                   WHERE category = '${category}'
                   AND released = 1`;

    db.query(query, (err, results) => {
        res.json(results);
    });
});
```

**What an attacker does:**

```
# 1. UNION-based extraction — dump all users
GET /api/products?category=' UNION SELECT username,password,null FROM users--

Resulting SQL:
SELECT id, name, price FROM products
WHERE category = '' UNION SELECT username,password,null FROM users--'
AND released = 1

# 2. Boolean-based blind — extract data one bit at a time
GET /api/products?category=Gifts' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='admin')='a'--

# 3. Time-based blind — when no output is visible
GET /api/products?category=Gifts' AND IF(1=1,SLEEP(5),0)--

# 4. Authentication bypass
POST /api/login
body: username=admin'--&password=anything

SQL becomes:
SELECT * FROM users WHERE username = 'admin'--' AND password = 'anything'
The -- comments out the password check entirely.

# 5. Stacked queries — destructive
GET /api/products?category=Gifts'; DROP TABLE users;--
```

---

## Fix — Tier 1: Parameterized Queries (Immediate)

```python
# FIXED — Parameterized query (Django)

def search_products(request):
    category = request.GET.get('category', '')

    cursor = connection.cursor()
    cursor.execute(
        "SELECT id, name, price FROM products "
        "WHERE category = %s AND released = 1",
        [category]  # Parameter passed separately — NEVER interpolated
    )
    rows = cursor.fetchall()
    return JsonResponse({'products': [
        {'id': r[0], 'name': r[1], 'price': r[2]}
        for r in rows
    ]})
```

```java
// FIXED — PreparedStatement (Java / JDBC)

public List<Product> searchProducts(String category) {
    String query = "SELECT * FROM products "
                 + "WHERE category = ? AND released = 1";

    PreparedStatement pstmt = connection.prepareStatement(query);
    pstmt.setString(1, category);  // Bound parameter — escaped by driver
    ResultSet rs = pstmt.executeQuery();
    // ...
}
```

```javascript
// FIXED — Parameterized query (Node.js / MySQL2)

app.get('/api/products', (req, res) => {
    const category = req.query.category;

    db.query(
        'SELECT * FROM products WHERE category = ? AND released = 1',
        [category],  // Parameter binding
        (err, results) => {
            res.json(results);
        }
    );
});
```

---

## Fix — Tier 2: ORM Usage (Architectural)

```python
# BEST PRACTICE — Django ORM (SQL injection is structurally impossible)

from .models import Product

def search_products(request):
    category = request.GET.get('category', '')

    products = Product.objects.filter(
        category=category,
        released=True
    ).values('id', 'name', 'price')

    # Django ORM generates parameterized queries internally:
    # SELECT id, name, price FROM products
    # WHERE category = %s AND released = %s
    # params: [category, True]

    return JsonResponse({'products': list(products)})


# WARNING — ORM bypass patterns that REINTRODUCE SQLi:

# VULNERABLE — .raw() with string formatting
Product.objects.raw(
    "SELECT * FROM products WHERE category = '%s'" % category
)

# VULNERABLE — .extra() with string formatting
Product.objects.extra(
    where=["category = '%s'" % category]
)

# SAFE — .raw() with parameterized binding
Product.objects.raw(
    "SELECT * FROM products WHERE category = %s",
    [category]
)
```

---

## Fix — Tier 3: Input Validation + WAF (Defense in Depth)

```python
# validators.py — Allowlist validation for known-safe inputs

import re

VALID_CATEGORIES = {
    'electronics', 'clothing', 'food', 'gifts',
    'home', 'sports', 'toys', 'books'
}

def validate_category(value):
    """
    Allowlist validation — only permit known categories.
    This is a defense-in-depth layer, NOT a replacement
    for parameterized queries.
    """
    if value.lower() not in VALID_CATEGORIES:
        raise ValueError(f"Invalid category: {value}")
    return value.lower()

def validate_sort_column(value):
    """
    Column names CANNOT be parameterized in SQL.
    ORDER BY ? does not work in most databases.
    Must use strict allowlist.
    """
    ALLOWED_COLUMNS = {'name', 'price', 'created_at', 'rating'}
    if value not in ALLOWED_COLUMNS:
        raise ValueError(f"Invalid sort column: {value}")
    return value

# views.py — Defense in depth stack

def search_products(request):
    # Layer 1: Input validation (allowlist)
    try:
        category = validate_category(
            request.GET.get('category', '')
        )
    except ValueError:
        return JsonResponse({'error': 'Invalid category'}, status=400)

    # Layer 2: ORM (parameterized by default)
    products = Product.objects.filter(
        category=category,
        released=True
    )

    # Layer 3: Output encoding (serializer with explicit fields)
    return JsonResponse({
        'products': list(products.values('id', 'name', 'price'))
    })
```

---

## Source Code Review Checklist

```
☐ Search for string concatenation: + , % , f"", .format()
  in any file near SQL keywords (SELECT, INSERT, UPDATE, DELETE)
☐ Search for .raw(), .extra(), .execute() with non-parameterized args
☐ Search for ORDER BY, GROUP BY with user input (can't parameterize)
☐ Search for LIKE clauses — % and _ are wildcards in SQL
☐ Search for IN clauses built by string joining
☐ Verify every cursor.execute() uses parameter binding
☐ Check stored procedures — they can be vulnerable too
☐ Check for second-order SQLi — data stored safely but
  used unsafely in a later query
```

---

## The Interview Answer

> *"SQL injection occurs when user-controlled input is concatenated directly into SQL queries rather than passed as bound parameters. The fix is parameterized queries — every database driver supports them. The query structure is sent to the database first, then user data is sent separately as typed parameters that can never be interpreted as SQL syntax. At the ORM level, frameworks like Django and SQLAlchemy generate parameterized queries automatically, making SQLi structurally impossible — unless developers bypass the ORM with .raw() or .extra() using string formatting. During source code review, the red flags are string concatenation operators anywhere near SQL keywords, especially in ORDER BY and LIKE clauses where parameterization has limitations. Defense in depth adds allowlist input validation and WAF rules, but the parameterized query is the actual control — everything else is a safety net."*
