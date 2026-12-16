"""
Greeting Card Studio - intentionally VULNERABLE lab app (WEB-200 Module 09).

A toy "personalised greeting" service. The /greet endpoint builds a Jinja2
template string out of the user-supplied 'name' and renders it, which is the
textbook Server-Side Template Injection sink. Do NOT deploy this. It is a
teaching target. Bind to localhost only. See lab/README.md.
"""

import os

from flask import Flask, render_template_string, request

app = Flask(__name__)

# A secret the app stores in its Flask config. In Flask the 'config' object is
# exposed to every template context, so SSTI can read this with no object
# traversal at all -> {{ config['LAB_SECRET'] }}. (Lab marker.)
app.config["LAB_SECRET"] = "JINJA-LAB{fl4sk_c0nfig_0bject_l3aked}"
app.config["SECRET_KEY"] = "do-not-reuse-this-lab-signing-key"


SAMPLE = ["Alex", "Priya", "Sam"]


@app.route("/")
def index():
    cards = "\n".join(
        f'    <li><a href="/greet?name={n}">Greet {n}</a></li>' for n in SAMPLE
    )
    return f"""<!doctype html>
<html>
<head><title>Greeting Card Studio</title></head>
<body>
  <h1>Greeting Card Studio</h1>
  <p>Generate a personalised greeting. Pass your name to <code>/greet?name=</code>.</p>
  <ul>
{cards}
  </ul>
</body>
</html>"""


# VULNERABLE: the 'name' value is concatenated INTO the template source before
# Jinja2 parses it, so any Jinja2 expression in 'name' is compiled and executed
# server-side. The SAFE version would be:
#     render_template_string("<h2>Hello {{ name }}</h2>", name=name)
# i.e. pass the value as data, with the template string held constant.
@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    template = "<h2>Hello " + name + ", enjoy your card!</h2>"
    return render_template_string(template)


if __name__ == "__main__":
    # Lab only. Never expose beyond 127.0.0.1.
    app.run(host="0.0.0.0", port=8080)
