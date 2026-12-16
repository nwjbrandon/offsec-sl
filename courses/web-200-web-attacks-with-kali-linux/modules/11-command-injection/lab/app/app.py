"""
NetDiag Console — intentionally VULNERABLE lab app (WEB-200 Module 11).

Do NOT deploy this. It is a teaching target: user input is concatenated into a
string that is handed to a shell (`shell=True`), so OS command injection is
possible on every endpoint that shells out. Bind to localhost only.
See ../README.md.

Endpoints
  GET /          -> home page / tool menu
  GET /ping      -> in-band injection sink (returns command output)
  GET /resolve   -> BLIND injection sink (output discarded, canned response)
  GET /trace     -> in-band sink behind a NAIVE character blocklist
"""

import subprocess

from flask import Flask, Response, request

app = Flask(__name__)

# A naive, character-based "defence". It rejects the obvious shell separators
# and spaces but does NOT normalise the input, so plenty of shell syntax that
# does the same job slips straight through (newline as a separator, ${IFS} for
# whitespace, brace/variable expansion, etc.). See the module content.
BLOCKED = [";", "&", "|", "`", "$(", " ", "\t"]

HOME = """<!doctype html>
<html>
<head><title>NetDiag Console</title></head>
<body>
  <h1>NetDiag Console</h1>
  <p>Internal network diagnostics. Enter a host or IP address.</p>
  <ul>
    <li><b>Ping</b>:    <code>/ping?host=127.0.0.1</code>    &mdash; reachability test (shows output)</li>
    <li><b>Resolve</b>: <code>/resolve?host=localhost</code> &mdash; DNS lookup (queued, no output)</li>
    <li><b>Trace</b>:   <code>/trace?host=127.0.0.1</code>    &mdash; hardened reachability test</li>
  </ul>
</body>
</html>"""


def run_shell(cmd, timeout=30):
    """Run a command line THROUGH A SHELL and return combined output."""
    try:
        proc = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        return "diagnostic timed out\n"


@app.route("/")
def index():
    return HOME


# VULNERABLE (in-band): the user-supplied host is pasted straight into a shell
# command line. Any shell metacharacter the user sends is interpreted by /bin/sh
# and the command's output is returned to the client.
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = "ping -c 2 " + host
    return Response(run_shell(cmd), mimetype="text/plain")


# VULNERABLE (blind): identical injection, but the output is thrown away and the
# client always sees the same canned message. The only side channels are TIME
# (make the command sleep) and OUT-OF-BAND network callbacks (make the command
# talk to a host you control).
@app.route("/resolve")
def resolve():
    host = request.args.get("host", "localhost")
    cmd = "nslookup " + host
    run_shell(cmd)  # output deliberately discarded
    return Response("Lookup request has been queued with the resolver.\n",
                    mimetype="text/plain")


# VULNERABLE (filtered, in-band): same sink, but input is first passed through
# the naive blocklist above. A payload using only allowed bytes still reaches
# the shell.
@app.route("/trace")
def trace():
    host = request.args.get("host", "127.0.0.1")
    for bad in BLOCKED:
        if bad in host:
            return Response(
                "Rejected: illegal character in host.\n",
                status=400,
                mimetype="text/plain",
            )
    cmd = "ping -c 1 " + host
    return Response(run_shell(cmd), mimetype="text/plain")


if __name__ == "__main__":
    # Lab only. The container binds this to 127.0.0.1 on the host.
    app.run(host="0.0.0.0", port=8000)
