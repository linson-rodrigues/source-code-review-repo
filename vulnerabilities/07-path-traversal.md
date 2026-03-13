# 7. PATH TRAVERSAL / DIRECTORY TRAVERSAL

**OWASP Category:** A01:2021 — Broken Access Control
**PortSwigger Lab:** Path traversal
**CWE:** CWE-22

---

## The Vulnerable Code

```python
# VULNERABLE — User controls file path
# views.py

import os
from django.http import FileResponse

def download_file(request):
    filename = request.GET.get('file', '')

    # Problem: User controls the path, no validation
    filepath = os.path.join('/var/www/uploads/', filename)

    return FileResponse(open(filepath, 'rb'))
```

```javascript
// VULNERABLE — Node.js file serving
const path = require('path');
const fs = require('fs');

app.get('/api/files', (req, res) => {
    const filename = req.query.name;
    const filepath = path.join(__dirname, 'uploads', filename);

    // path.join does NOT prevent traversal
    // path.join('/uploads', '../../../etc/passwd')
    //   → '/etc/passwd'

    res.sendFile(filepath);
});
```

**What an attacker does:**

```
# Basic traversal
GET /api/files?file=../../../etc/passwd
GET /api/files?file=....//....//....//etc/passwd  (filter bypass)

# URL encoded
GET /api/files?file=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd

# Double URL encoded
GET /api/files?file=%252e%252e%252f%252e%252e%252fetc/passwd

# Null byte (older systems)
GET /api/files?file=../../../etc/passwd%00.jpg

# Windows paths
GET /api/files?file=..\..\..\windows\system32\config\sam
GET /api/files?file=....\/....\/etc/passwd
```

---

## Fix — Validate Canonical Path

```python
# FIXED — Canonical path validation

import os
from pathlib import Path
from django.http import FileResponse, JsonResponse

UPLOAD_DIR = Path('/var/www/uploads').resolve()

def download_file(request):
    filename = request.GET.get('file', '')

    # Step 1: Reject obvious traversal characters
    if '..' in filename or filename.startswith('/'):
        return JsonResponse({'error': 'Invalid filename'}, status=400)

    # Step 2: Construct and resolve the full path
    # resolve() follows symlinks and normalizes the path
    requested_path = (UPLOAD_DIR / filename).resolve()

    # Step 3: Verify the resolved path is still within UPLOAD_DIR
    # This is the actual security check
    if not str(requested_path).startswith(str(UPLOAD_DIR)):
        return JsonResponse({'error': 'Access denied'}, status=403)

    # Step 4: Verify file exists
    if not requested_path.is_file():
        return JsonResponse({'error': 'Not found'}, status=404)

    return FileResponse(open(requested_path, 'rb'))
```

```javascript
// FIXED — Node.js with path resolution check

const path = require('path');
const fs = require('fs');

const UPLOAD_DIR = path.resolve(__dirname, 'uploads');

app.get('/api/files', (req, res) => {
    const filename = req.query.name;

    // Resolve the full path
    const requestedPath = path.resolve(UPLOAD_DIR, filename);

    // Verify it's within the allowed directory
    if (!requestedPath.startsWith(UPLOAD_DIR + path.sep)) {
        return res.status(403).json({ error: 'Access denied' });
    }

    if (!fs.existsSync(requestedPath)) {
        return res.status(404).json({ error: 'Not found' });
    }

    res.sendFile(requestedPath);
});
```

**Source Code Review Checklist for Path Traversal:**

```
☐ Search for open(), file(), FileResponse, sendFile, readFile
  where filename comes from user input
☐ Search for os.path.join, path.join with user-controlled segments
☐ Check if path.resolve/realpath is used BEFORE access
☐ Verify result is within expected directory (startswith check)
☐ Check for URL decoding before validation (double-encoding bypass)
☐ Look for symlink following — resolve() catches these
☐ Check file upload endpoints for stored path traversal
```
