# 21. PROTOTYPE POLLUTION

**OWASP Category:** A03:2021 — Injection
**PortSwigger Lab:** Prototype pollution
**CWE:** CWE-1321

---

## The Vulnerable Code

```javascript
// VULNERABLE — Recursive merge without prototype check

function merge(target, source) {
    for (let key in source) {
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (!target[key]) target[key] = {};
            merge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

// User input:
const userInput = JSON.parse('{"__proto__": {"isAdmin": true}}');

const config = {};
merge(config, userInput);

// Now Object.prototype.isAdmin = true
// EVERY object in the application now has isAdmin = true

const user = {};
console.log(user.isAdmin);  // true — prototype polluted!
```

```javascript
// VULNERABLE — Express route that triggers pollution

app.put('/api/user/settings', (req, res) => {
    const settings = {};
    merge(settings, req.body);
    // If req.body = {"__proto__": {"role": "admin"}}
    // All objects now have role = "admin"
});
```

---

## Fix — Prototype-Safe Merge

```javascript
// FIXED — Reject prototype keys

function safeMerge(target, source) {
    for (let key in source) {
        // Block prototype pollution vectors
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
            continue;  // Skip dangerous keys
        }

        if (source.hasOwnProperty(key)) {
            if (typeof source[key] === 'object' && source[key] !== null) {
                if (!target[key]) target[key] = {};
                safeMerge(target[key], source[key]);
            } else {
                target[key] = source[key];
            }
        }
    }
    return target;
}

// BETTER — Use Object.create(null) for config objects
const config = Object.create(null);  // No prototype chain
// config.__proto__ is undefined — pollution impossible

// BEST — Use Map instead of plain objects
const settings = new Map();
settings.set('theme', 'dark');
// Maps are not affected by prototype pollution

// ALSO — Freeze the prototype
Object.freeze(Object.prototype);
// Prevents any modification to Object.prototype
// Caution: may break some libraries
```

**Source Code Review Checklist for Prototype Pollution:**

```
☐ Search for recursive merge/extend/assign functions
☐ Check if __proto__, constructor, prototype keys are filtered
☐ Search for lodash.merge, jQuery.extend, deep-extend — some versions vulnerable
☐ Check for Object.create(null) usage on config objects
☐ Look for JSON.parse output flowing into merge operations
☐ Verify library versions (lodash < 4.17.12 is vulnerable)
```
