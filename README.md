# 🔍 Source Code Security Review — Complete Reference

A comprehensive, hands-on guide covering **25 web application vulnerability classes** with vulnerable code samples, real attack payloads, tiered remediation patterns, and source code review checklists.

Built for **security engineers**, **penetration testers**, and **AppSec professionals** preparing for security interviews or conducting code audits.

---

## 📋 What's Inside

Every vulnerability entry follows a consistent structure:

| Section | Description |
|---------|-------------|
| **Vulnerable Code** | Real-world insecure patterns in Python/Django, Java, Node.js |
| **Attack Payload** | Exact exploitation steps an attacker would use |
| **Fix — Tier 1** | Immediate, single-point remediation |
| **Fix — Tier 2** | Architectural / framework-level control |
| **Fix — Tier 3** | Defense-in-depth hardening |
| **Code Review Checklist** | What to grep/search for during audit |
| **Interview Answer** | One-paragraph summary for technical interviews |

---

## 🗂️ Vulnerability Index

### Injection

| # | Vulnerability | OWASP | CWE | File |
|---|-------------|-------|-----|------|
| 01 | [SQL Injection](vulnerabilities/01-sql-injection.md) | A03:2021 | CWE-89 | `01-sql-injection.md` |
| 02 | [Cross-Site Scripting (XSS)](vulnerabilities/02-xss.md) | A03:2021 | CWE-79 | `02-xss.md` |
| 06 | [OS Command Injection](vulnerabilities/06-command-injection.md) | A03:2021 | CWE-78 | `06-command-injection.md` |
| 08 | [Server-Side Template Injection](vulnerabilities/08-ssti.md) | A03:2021 | CWE-1336 | `08-ssti.md` |
| 05 | [XML External Entity (XXE)](vulnerabilities/05-xxe.md) | A05:2021 | CWE-611 | `05-xxe.md` |
| 22 | [NoSQL Injection](vulnerabilities/22-nosql-injection.md) | A03:2021 | CWE-943 | `22-nosql-injection.md` |
| 23 | [LDAP Injection](vulnerabilities/23-ldap-injection.md) | A03:2021 | CWE-90 | `23-ldap-injection.md` |
| 21 | [Prototype Pollution](vulnerabilities/21-prototype-pollution.md) | A03:2021 | CWE-1321 | `21-prototype-pollution.md` |

### Authentication & Access Control

| # | Vulnerability | OWASP | CWE | File |
|---|-------------|-------|-----|------|
| 10 | [Authentication Bypass](vulnerabilities/10-authentication-bypass.md) | A07:2021 | CWE-287 | `10-authentication-bypass.md` |
| 11 | [Broken Access Control (IDOR/BOLA)](vulnerabilities/11-broken-access-control.md) | A01:2021 | CWE-639 | `11-broken-access-control.md` |
| 03 | [Cross-Site Request Forgery (CSRF)](vulnerabilities/03-csrf.md) | A01:2021 | CWE-352 | `03-csrf.md` |
| 16 | [JWT Attacks](vulnerabilities/16-jwt-attacks.md) | A02:2021 | CWE-345 | `16-jwt-attacks.md` |
| 17 | [CORS Misconfiguration](vulnerabilities/17-cors-misconfiguration.md) | A01:2021 | CWE-942 | `17-cors-misconfiguration.md` |
| 18 | [Clickjacking](vulnerabilities/18-clickjacking.md) | A01:2021 | CWE-1021 | `18-clickjacking.md` |
| 19 | [Open Redirect](vulnerabilities/19-open-redirect.md) | A01:2021 | CWE-601 | `19-open-redirect.md` |

### Data Protection & Configuration

| # | Vulnerability | OWASP | CWE | File |
|---|-------------|-------|-----|------|
| 13 | [Cryptographic Failures](vulnerabilities/13-cryptographic-failures.md) | A02:2021 | CWE-327 | `13-cryptographic-failures.md` |
| 12 | [Security Misconfiguration](vulnerabilities/12-security-misconfiguration.md) | A05:2021 | CWE-16 | `12-security-misconfiguration.md` |
| 09 | [Insecure Deserialization](vulnerabilities/09-insecure-deserialization.md) | A08:2021 | CWE-502 | `09-insecure-deserialization.md` |
| 15 | [File Upload Vulnerabilities](vulnerabilities/15-file-upload.md) | A04:2021 | CWE-434 | `15-file-upload.md` |
| 07 | [Path Traversal](vulnerabilities/07-path-traversal.md) | A01:2021 | CWE-22 | `07-path-traversal.md` |
| 04 | [Server-Side Request Forgery (SSRF)](vulnerabilities/04-ssrf.md) | A10:2021 | CWE-918 | `04-ssrf.md` |

### Advanced

| # | Vulnerability | OWASP | CWE | File |
|---|-------------|-------|-----|------|
| 14 | [HTTP Request Smuggling](vulnerabilities/14-http-request-smuggling.md) | A05:2021 | CWE-444 | `14-http-request-smuggling.md` |
| 20 | [Race Conditions (TOCTOU)](vulnerabilities/20-race-conditions.md) | A04:2021 | CWE-367 | `20-race-conditions.md` |
| 24 | [WebSocket Vulnerabilities](vulnerabilities/24-websocket-vulnerabilities.md) | A01:2021 | CWE-1385 | `24-websocket-vulnerabilities.md` |
| 25 | [HTTP Host Header Attacks](vulnerabilities/25-host-header-attacks.md) | A05:2021 | CWE-644 | `25-host-header-attacks.md` |

---

## ✅ Checklists

| File | Purpose |
|------|---------|
| [Master Code Review Checklist](checklists/master-review-checklist.md) | Complete audit checklist organized by vulnerability category |
| [MITRE ATT&CK Mapping](checklists/mitre-attack-mapping.md) | Maps each web vulnerability to MITRE ATT&CK techniques |

---

## 🗺️ OWASP Top 10 (2021) Coverage Map

```
A01 — Broken Access Control          → IDOR, CSRF, CORS, Clickjacking, Open Redirect, Path Traversal
A02 — Cryptographic Failures         → Crypto, JWT Attacks
A03 — Injection                      → SQLi, XSS, CMDi, SSTI, NoSQLi, LDAPi, Prototype Pollution
A04 — Insecure Design                → File Upload, Race Conditions
A05 — Security Misconfiguration      → Misconfig, XXE, Request Smuggling, Host Header
A07 — Identification & Auth Failures → Authentication Bypass
A08 — Software & Data Integrity      → Insecure Deserialization
A10 — SSRF                           → Server-Side Request Forgery
```

---

## 🛠️ Languages & Frameworks Covered

- **Python** — Django, Flask, raw stdlib
- **Java** — Spring Boot, Servlets, JDBC
- **JavaScript** — Node.js, Express, client-side DOM
- **Configuration** — Nginx, AWS, Docker

---

## 📖 How to Use This Repo

**For interview prep:** Read each vulnerability's "Interview Answer" section — these are battle-tested one-paragraph summaries.

**For code review practice:** Use the "Vulnerable Code" sections as exercises — try to spot the bug before reading the fix. Then use the "Code Review Checklist" to build muscle memory for real audits.

**For building detections:** The MITRE ATT&CK mapping connects web vulnerabilities to endpoint telemetry — useful for Security Researcher and Detection Engineer roles.

**For remediation guidance:** The tiered fix approach (Tier 1 → Tier 2 → Tier 3) mirrors real-world remediation where you ship a hotfix first, then architect a proper control.

---

## 📚 References

- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Testing Guide v4](https://owasp.org/www-project-web-security-testing-guide/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

## 📝 License

This repository is for educational and professional development purposes. All code examples are intentionally vulnerable or intentionally secure — do not use vulnerable examples in production.

MIT License — see [LICENSE](LICENSE)

---

*Built by a security engineer, for security engineers.*
