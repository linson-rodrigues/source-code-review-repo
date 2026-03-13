# 8. SERVER-SIDE TEMPLATE INJECTION (SSTI)

**OWASP Category:** A03:2021 — Injection
**PortSwigger Lab:** Server-side template injection
**CWE:** CWE-1336

---

## The Vulnerable Code

```python
# VULNERABLE — User input in template string
# views.py (Flask/Jinja2)

from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')

    # Problem: User input rendered as part of the template
    # NOT as template data
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)

    # SAFE alternative:
    # return render_template_string("<h1>Hello {{ name }}!</h1>", name=name)
```

```python
# VULNERABLE — Django with Template() constructor
from django.template import Template, Context

def greet(request):
    name = request.GET.get('name', 'World')

    # User input becomes part of template source
    t = Template(f"<h1>Hello {name}!</h1>")
    return HttpResponse(t.render(Context()))
```

**What an attacker does:**

```
# 1. Confirm SSTI — template expression evaluation
GET /greet?name={{7*7}}
Response: <h1>Hello 49!</h1>

# 2. Read config/secrets (Jinja2)
GET /greet?name={{config.SECRET_KEY}}
GET /greet?name={{request.application.__globals__}}

# 3. Remote Code Execution (Jinja2)
GET /greet?name={{''.__class__.__mro__[1].__subclasses__()}}
# Find subprocess.Popen or os._wrap_close in subclass list

# Full RCE payload:
GET /greet?name={{''.__class__.__mro__[1].__subclasses__()[408]('id',shell=True,stdout=-1).communicate()}}

# 4. RCE via lipsum (shorter payload)
GET /greet?name={{lipsum.__globals__['os'].popen('id').read()}}

# 5. Twig (PHP) RCE
GET /greet?name={{['id']|filter('system')}}

# 6. Freemarker (Java) RCE
GET /greet?name=<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
```

---

## Fix — Never Use User Input as Template Source

```python
# FIXED — User input as template DATA, not template SOURCE

from flask import render_template_string

@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')

    # SAFE: name is passed as a variable, NOT interpolated
    # into the template string
    return render_template_string(
        "<h1>Hello {{ name }}!</h1>",
        name=name  # Template engine auto-escapes this
    )

# EVEN BETTER — Use template files, not strings
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    return render_template('greet.html', name=name)
```

```python
# Jinja2 sandbox (if dynamic templates are truly required)
from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment()
# Blocks access to dangerous attributes:
# __class__, __subclasses__, __globals__, etc.

template = env.from_string(user_template)
result = template.render(data=safe_data)
```

**Source Code Review Checklist for SSTI:**

```
☐ Search for render_template_string(), Template() with user input
☐ Search for f-strings or .format() before template rendering
☐ Check if user input ever becomes part of template source
☐ Look for Jinja2, Mako, Twig, Freemarker, Velocity template engines
☐ Verify templates are loaded from files, not constructed dynamically
☐ Check for sandbox usage if dynamic templates are needed
☐ Test for {{7*7}} or ${7*7} reflection in responses
```
