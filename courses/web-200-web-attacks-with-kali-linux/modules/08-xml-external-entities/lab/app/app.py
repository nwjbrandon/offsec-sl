#!/usr/bin/env python3
"""Intentionally vulnerable XXE target (LOCAL LAB ONLY).

A tiny "product catalog" service that imports XML. The parser is configured the *dangerous* way
on purpose: external entities are resolved, DTDs are loaded, and network access is allowed. This
is the misconfiguration this module teaches you to find and fix.

Endpoints
  GET  /                 help / API description
  POST /api/import       parses XML, REFLECTS the <name> element back, and RETURNS PARSE ERRORS
                         (in-band file read + error-based XXE live here)
  POST /api/subscribe    parses XML but returns a fixed message and SWALLOWS errors
                         (fully BLIND — forces out-of-band exfiltration)

Everything is bound to 0.0.0.0 inside the container and published only on 127.0.0.1 by the
compose file. Do not deploy this anywhere real.
"""
from flask import Flask, request, Response
from lxml import etree

app = Flask(__name__)

# --- The vulnerability is this parser configuration -------------------------------------------
#   resolve_entities=True  -> general + parameter entities are expanded (XML_PARSE_NOENT)
#   load_dtd=True          -> the DOCTYPE's DTD (incl. an external SYSTEM DTD) is loaded
#   no_network=False       -> SYSTEM identifiers may use http(s):// (enables SSRF + OOB)
#   huge_tree=True         -> lifts libxml2's default entity-expansion safety limits
# A SAFE service would use defusedxml, or disable all three of the first flags.
def vuln_parser():
    # A fresh parser per request so its error_log only holds this request's messages.
    return etree.XMLParser(
        resolve_entities=True,
        load_dtd=True,
        no_network=False,
        dtd_validation=False,
        huge_tree=True,
    )

INDEX = """XXE lab target (LOCAL ONLY)

POST /api/import     Content-Type: application/xml
    Imports a product and echoes the <name> back. Returns the parser error on failure.
    Example body:
        <?xml version="1.0"?>
        <catalog><product><name>Widget</name><price>9.99</price></product></catalog>

POST /api/subscribe  Content-Type: application/xml
    Registers a subscriber. Always replies "Subscription received" and hides any error.
    Example body:
        <?xml version="1.0"?>
        <subscriber><email>a@b.test</email></subscriber>

These endpoints parse XML with external entities ENABLED. That is the bug you are here to study.
"""


@app.get("/")
def index():
    return Response(INDEX, mimetype="text/plain")


@app.post("/api/import")
def import_xml():
    data = request.get_data()
    parser = vuln_parser()
    try:
        root = etree.fromstring(data, parser)
    except etree.XMLSyntaxError as exc:
        # Verbose error returned to the client -> this is what makes error-based XXE possible.
        return Response("Import failed: %s\n" % exc, status=400, mimetype="text/plain")
    # Verbose services often echo non-fatal parser warnings too. libxml2 reports a failed
    # external-entity load as a *warning*, not an exception -> error-based XXE exfiltrates here.
    warnings = "".join("Import warning: %s\n" % e.message for e in parser.error_log)
    name = root.findtext(".//name")
    if name is None:
        return Response(warnings + "Import failed: no <name> element found\n", status=400,
                        mimetype="text/plain")
    # The entity in <name> has already been expanded by the parser -> in-band reflection.
    return Response(warnings + "Imported product: %s\n" % name, mimetype="text/plain")


@app.post("/api/subscribe")
def subscribe():
    data = request.get_data()
    try:
        # The parse still happens (and still fetches external entities/DTDs), but we never
        # reflect anything and we hide errors: the channel is blind.
        etree.fromstring(data, vuln_parser())
    except etree.XMLSyntaxError:
        pass
    return Response("Subscription received\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
