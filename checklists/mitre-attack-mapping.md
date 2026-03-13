# MITRE ATT&CK Mapping — Web Vulnerability Classes

Maps each web application vulnerability to relevant MITRE ATT&CK techniques for detection engineering and threat hunting.

---

## Mapping Table

| Vulnerability | MITRE Technique | Technique ID | Tactic |
|--------------|----------------|-------------|--------|
| SQL Injection | Exploit Public-Facing Application | T1190 | Initial Access |
| XSS (Stored) | Drive-by Compromise | T1189 | Initial Access |
| XSS (Reflected) | Phishing: Spearphishing Link | T1566.002 | Initial Access |
| XSS (Cookie Theft) | Steal Web Session Cookie | T1539 | Credential Access |
| SSRF | Trusted Relationship | T1199 | Initial Access |
| SSRF (Cloud Metadata) | Unsecured Credentials: Cloud Instance Metadata | T1552.005 | Credential Access |
| Command Injection | Command and Scripting Interpreter | T1059 | Execution |
| File Upload (Web Shell) | Server Software Component: Web Shell | T1505.003 | Persistence |
| Path Traversal | File and Directory Discovery | T1083 | Discovery |
| Deserialization RCE | Exploitation for Client Execution | T1203 | Execution |
| Authentication Bypass | Valid Accounts | T1078 | Initial Access |
| Brute Force | Brute Force | T1110 | Credential Access |
| Credential Stuffing | Brute Force: Credential Stuffing | T1110.004 | Credential Access |
| IDOR / BOLA | Data from Cloud Storage Object | T1530 | Collection |
| Privilege Escalation | Exploitation for Privilege Escalation | T1068 | Privilege Escalation |
| Race Condition (Financial) | Resource Hijacking | T1496 | Impact |
| CSRF | Forced Authentication | T1187 | Credential Access |
| JWT Forgery | Forge Web Credentials | T1606 | Credential Access |
| Open Redirect | Phishing: Spearphishing Link | T1566.002 | Initial Access |
| HTTP Request Smuggling | Exploit Public-Facing Application | T1190 | Initial Access |
| XXE (File Read) | Data from Information Repositories | T1213 | Collection |
| XXE (SSRF) | Exploitation of Remote Services | T1210 | Lateral Movement |
| SSTI (RCE) | Command and Scripting Interpreter: Python | T1059.006 | Execution |
| CORS Exploitation | Steal Web Session Cookie | T1539 | Credential Access |
| LDAP Injection | Exploit Public-Facing Application | T1190 | Initial Access |
| NoSQL Injection | Exploit Public-Facing Application | T1190 | Initial Access |
| Prototype Pollution | Exploit Public-Facing Application | T1190 | Initial Access |
| WebSocket Hijacking | Adversary-in-the-Middle | T1557 | Credential Access |
| Host Header Poisoning | Phishing: Spearphishing Link | T1566.002 | Initial Access |
| Security Misconfiguration | Unsecured Credentials: Credentials in Files | T1552.001 | Credential Access |
| Cryptographic Failures | Unsecured Credentials | T1552 | Credential Access |

---

## Detection Opportunities by Tactic

### Initial Access
- Monitor web application logs for SQLi signatures (`UNION SELECT`, `OR 1=1`, `--`, `';`)
- Alert on suspicious User-Agent or Referer headers in access logs
- Track geographic anomalies in authentication requests
- Monitor for unusual HTTP methods (TRACE, PUT, DELETE) on public endpoints

### Execution
- Monitor process creation from web server processes (httpd, nginx, gunicorn spawning bash/sh)
- Alert on outbound connections from web server processes to unexpected IPs
- Track Python/Node.js child process creation patterns

### Persistence
- Monitor web root directories for new file creation (web shells)
- Track changes to `.htaccess`, `web.config`, or server configuration files
- Alert on new cron jobs or scheduled tasks created by web server user

### Credential Access
- Monitor for high-volume authentication failures (brute force)
- Track session token usage from multiple IPs (session hijacking)
- Alert on password reset requests at unusual rates
- Monitor for cloud metadata endpoint access from application servers

### Collection
- Track API responses with abnormally large payloads (data exfiltration via IDOR)
- Monitor for sequential resource ID access patterns (IDOR enumeration)
- Alert on bulk data export from authenticated sessions

---

## KQL Detection Examples (Microsoft Defender / Sentinel)

```kql
// Detect potential SQL injection attempts in web logs
WebAppLogs
| where RequestUrl has_any ("UNION", "SELECT", "OR 1=1", "--", "';", "SLEEP(", "BENCHMARK(")
| where ResponseCode == 200
| summarize AttemptCount = count() by SourceIP, RequestUrl, bin(TimeGenerated, 5m)
| where AttemptCount > 5

// Detect potential SSRF to cloud metadata
NetworkEvents
| where RemoteIP == "169.254.169.254"
| where InitiatingProcess has_any ("python", "node", "java", "ruby", "php")
| project TimeGenerated, DeviceName, InitiatingProcess, RemoteUrl

// Detect web shell file creation
FileCreationEvents
| where FolderPath has_any ("/var/www", "/htdocs", "/public_html", "wwwroot")
| where FileName endswith_cs ".php" or FileName endswith_cs ".jsp" or FileName endswith_cs ".aspx"
| where InitiatingProcess has_any ("httpd", "nginx", "w3wp", "java")

// Detect brute force authentication
SigninLogs
| where ResultType == "50126" // Invalid username or password
| summarize FailCount = count() by IPAddress, UserPrincipalName, bin(TimeGenerated, 10m)
| where FailCount > 20

// Detect sequential IDOR enumeration
WebAppLogs
| where RequestUrl matches regex @"/api/orders/\d+"
| extend OrderId = extract(@"/api/orders/(\d+)", 1, RequestUrl)
| summarize DistinctOrders = dcount(OrderId), OrderList = make_set(OrderId)
    by SourceIP, bin(TimeGenerated, 5m)
| where DistinctOrders > 50
```

---

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [OWASP to ATT&CK Mapping Project](https://owasp.org/www-project-attack-surface-detector/)
