"""
Acme Document Portal — intentionally VULNERABLE lab app (WEB-200 Module 07).

Do not deploy this. It is a teaching target that reads arbitrary files when
user input reaches the filesystem without canonicalisation. Bind to localhost
only. See lab/README.md.
"""

import os

from flask import Flask, Response, abort, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOCS_DIR = os.path.join(BASE_DIR, "documents")

# NOTE (lab marker): this token is planted inside the application source so
# that successfully disclosing this file proves source-code disclosure.
BUILD_TOKEN = "DT-LAB{s0urce_c0de_disclosed}"

DOCUMENTS = ["welcome.txt", "report-q1.txt", "price-list.txt"]


def read_file(path):
    with open(path, "rb") as fh:
        return fh.read()


@app.route("/")
def index():
    links = "\n".join(
        f'    <li><a href="/view?doc={d}">{d}</a> '
        f'(<a href="/download?file={d}">download</a>)</li>'
        for d in DOCUMENTS
    )
    return f"""<!doctype html>
<html>
<head><title>Acme Document Portal</title></head>
<body>
  <h1>Acme Document Portal</h1>
  <p>Browse the public document library. Each item can be viewed inline or
  downloaded.</p>
  <ul>
{links}
  </ul>
</body>
</html>"""


# VULNERABLE: user input is joined to the document root with no
# canonicalisation and no allowlist. "../" sequences and absolute paths both
# escape DOCS_DIR, so any file the process can read is served.
@app.route("/view")
def view():
    doc = request.args.get("doc", "welcome.txt")
    target = os.path.join(DOCS_DIR, doc)
    try:
        data = read_file(target)
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        abort(404)
    return Response(data, mimetype="text/plain")


# VULNERABLE: a naive, single-pass blocklist that strips "../" and "..\\".
# Because str.replace() is not applied recursively, a nested sequence such as
# "....//" collapses back into "../" after exactly one pass and slips through.
@app.route("/download")
def download():
    raw = request.args.get("file", "welcome.txt")
    cleaned = raw.replace("../", "").replace("..\\", "")
    target = os.path.join(DOCS_DIR, cleaned)
    try:
        data = read_file(target)
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        abort(404)
    filename = os.path.basename(cleaned) or "file"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    return Response(data, mimetype="application/octet-stream", headers=headers)


if __name__ == "__main__":
    # Lab only. Never expose beyond 127.0.0.1.
    app.run(host="0.0.0.0", port=8080)
