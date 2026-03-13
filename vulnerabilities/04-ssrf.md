# 4. SERVER-SIDE REQUEST FORGERY (SSRF)

**OWASP Category:** A10:2021 — Server-Side Request Forgery
**PortSwigger Lab:** SSRF
**CWE:** CWE-918

---

## The Vulnerable Code

```python
# VULNERABLE — Server fetches user-supplied URL
# views.py

import requests
from django.http import JsonResponse

def check_stock(request):
    # User supplies the URL to fetch
    stock_api_url = request.POST.get('stockApi')

    # Problem 1: No URL validation
    # Problem 2: Server makes request on behalf of user
    # Problem 3: Server has access to internal network

    response = requests.get(stock_api_url)
    return JsonResponse({'stock': response.text})
```

```javascript
// VULNERABLE — Node.js URL fetch
const axios = require('axios');

app.post('/api/fetch-url', async (req, res) => {
    const { url } = req.body;

    // Server fetches whatever URL the user provides
    const response = await axios.get(url);
    res.json({ content: response.data });
});
```

**What an attacker does:**

```
# 1. Access internal metadata service (AWS)
POST /api/check-stock
stockApi=http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Returns: AWS IAM temporary credentials
# Attacker now has AWS access keys

# 2. Scan internal network
POST /api/check-stock
stockApi=http://192.168.1.1:8080/admin

# 3. Access internal services
POST /api/check-stock
stockApi=http://localhost:6379/  # Redis
POST /api/check-stock
stockApi=http://internal-db.corp:3306/  # MySQL

# 4. Bypass filters with redirects
POST /api/check-stock
stockApi=https://attacker.com/redirect  # 302 → http://169.254.169.254/

# 5. Bypass filters with DNS rebinding
# Attacker's DNS: first query → attacker IP, second query → 169.254.169.254

# 6. Protocol smuggling
POST /api/check-stock
stockApi=gopher://localhost:6379/_*1%0d%0a$8%0d%0aSHUTDOWN%0d%0a
```

---

## Fix — Tier 1: URL Allowlist

```python
# FIXED — Strict URL allowlist

from urllib.parse import urlparse

ALLOWED_STOCK_HOSTS = {
    'api.stockservice.com',
    'backup.stockservice.com'
}

def check_stock(request):
    stock_api_url = request.POST.get('stockApi', '')

    # Parse and validate URL
    parsed = urlparse(stock_api_url)

    # Check 1: Only allow HTTPS
    if parsed.scheme != 'https':
        return JsonResponse(
            {'error': 'Only HTTPS allowed'}, status=400
        )

    # Check 2: Only allow known hosts
    if parsed.hostname not in ALLOWED_STOCK_HOSTS:
        return JsonResponse(
            {'error': 'Host not allowed'}, status=400
        )

    # Check 3: Don't allow ports other than 443
    if parsed.port and parsed.port != 443:
        return JsonResponse(
            {'error': 'Invalid port'}, status=400
        )

    response = requests.get(
        stock_api_url,
        timeout=5,
        allow_redirects=False  # Block redirect-based bypass
    )

    return JsonResponse({'stock': response.text})
```

---

## Fix — Tier 2: Indirect Reference + Network Segmentation

```python
# BEST PRACTICE — Never let user control the URL

STOCK_API_MAP = {
    'us-east': 'https://api.stockservice.com/v2/stock',
    'us-west': 'https://backup.stockservice.com/v2/stock',
    'eu':      'https://eu.stockservice.com/v2/stock'
}

def check_stock(request):
    # User selects a region, not a URL
    region = request.POST.get('region', 'us-east')
    product_id = request.POST.get('product_id', '')

    # Map user input to predefined URL
    base_url = STOCK_API_MAP.get(region)
    if not base_url:
        return JsonResponse({'error': 'Invalid region'}, status=400)

    # Validate product_id is numeric
    if not product_id.isdigit():
        return JsonResponse({'error': 'Invalid product'}, status=400)

    # Server constructs full URL — user never controls it
    url = f"{base_url}?product={product_id}"

    response = requests.get(url, timeout=5)
    return JsonResponse({'stock': response.text})
```

```yaml
# AWS: IMDSv2 — Require token for metadata access
# This blocks SSRF from reading metadata via simple GET

# Enforce IMDSv2 on all EC2 instances:
aws ec2 modify-instance-metadata-options \
    --instance-id i-1234567890abcdef0 \
    --http-tokens required \
    --http-put-response-hop-limit 1

# With IMDSv2, metadata requires a PUT to get a token first:
# PUT http://169.254.169.254/latest/api/token
#   Headers: X-aws-ec2-metadata-token-ttl-seconds: 21600
# Then GET with token in header
# SSRF via simple GET request no longer works
```

**Source Code Review Checklist for SSRF:**

```
☐ Search for requests.get(), urllib.urlopen(), fetch(), axios.get()
  where URL is user-controlled
☐ Search for any endpoint that takes a URL as input
☐ Check for file:// and gopher:// protocol handling
☐ Verify allow_redirects=False on outbound requests
☐ Check for internal IP address blocking (127.0.0.1, 169.254.x.x, 10.x.x.x, 172.16-31.x.x, 192.168.x.x)
☐ Check if IMDSv2 is enforced on AWS instances
☐ Verify DNS resolution happens AFTER URL validation (DNS rebinding)
☐ Check for URL parser inconsistencies (url@host bypasses)
```
