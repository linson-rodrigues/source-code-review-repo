# 22. NoSQL INJECTION

**OWASP Category:** A03:2021 — Injection
**CWE:** CWE-943

---

## The Vulnerable Code

```javascript
// VULNERABLE — MongoDB query with user input

app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;

    // If attacker sends: {"username": {"$gt": ""}, "password": {"$gt": ""}}
    // Query becomes: find where username > "" AND password > ""
    // Returns the first user in the collection → auth bypass

    const user = await db.collection('users').findOne({
        username: username,
        password: password
    });

    if (user) {
        res.json({ status: 'logged in', user: user.name });
    } else {
        res.status(401).json({ error: 'Invalid credentials' });
    }
});
```

```python
# VULNERABLE — MongoDB with PyMongo

def login(request):
    data = json.loads(request.body)

    user = db.users.find_one({
        'username': data['username'],  # Could be {"$ne": ""}
        'password': data['password']   # Could be {"$ne": ""}
    })
    # Returns any user where username != "" and password != ""
```

**What an attacker does:**

```json
// Authentication bypass
POST /api/login
Content-Type: application/json
{
    "username": {"$gt": ""},
    "password": {"$gt": ""}
}

// Extract data with $regex
POST /api/login
{
    "username": "admin",
    "password": {"$regex": "^a"}  // Test if password starts with 'a'
}
// Repeat with "^ab", "^ac", etc. to extract full password

// $where injection (JS execution on server)
POST /api/search
{
    "query": {"$where": "this.username == 'admin' && sleep(5000)"}
}
```

---

## Fix — Type Checking + Sanitization

```javascript
// FIXED — Enforce string type on all user inputs

app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;

    // Type check — reject objects/arrays
    if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ error: 'Invalid input type' });
    }

    // Now MongoDB operators like $gt cannot be injected
    // because the values are guaranteed to be strings

    const user = await db.collection('users').findOne({
        username: username,
        password: password  // Should use bcrypt comparison, not query
    });

    // ...
});

// BETTER — Use mongo-sanitize library
const sanitize = require('mongo-sanitize');

app.post('/api/login', async (req, res) => {
    const username = sanitize(req.body.username);  // Strips $ operators
    const password = sanitize(req.body.password);

    // ...
});

// BEST — Never query by password; hash and compare separately
app.post('/api/login', async (req, res) => {
    if (typeof req.body.username !== 'string') {
        return res.status(400).json({ error: 'Invalid input' });
    }

    const user = await db.collection('users').findOne({
        username: req.body.username
    });

    if (!user || !await bcrypt.compare(req.body.password, user.passwordHash)) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Authenticated
});
```
