# Web application assessment checklist (WEB-200 capstone)

Work top to bottom. Tick a box only when you have **evidence** (a saved
request/response, a screenshot, a flag). This mirrors the phases in
`content.md`. Use it against the local Meridian target only.

## 0. Scope & rules of engagement
- [ ] Target confirmed: `http://localhost:8080` (your own container).
- [ ] In scope: this host only. Out of scope: everything else.
- [ ] Destructive actions allowed? (lab = yes; note it anyway).
- [ ] Evidence directory created; note-taking tool open.

## 1. Recon & mapping
- [ ] Identify server/framework (response headers, error style, cookies).
- [ ] Fetch `/robots.txt`, `/sitemap.xml`, `/.git/`, common backup names.
- [ ] Read HTML source and JS for comments, hidden endpoints, API paths.
- [ ] Build a URL/endpoint inventory (page by page + any API routes).

## 2. Enumeration
- [ ] Content/parameter discovery (directories, files, params).
- [ ] Map each input: query string, form field, header, cookie, path segment.
- [ ] Identify authentication surface and session mechanism (cookie flags).
- [ ] Note any object identifiers that look sequential/guessable.

## 3. Systematic testing (per vuln class)
- [ ] Access control / IDOR: can you reach another user's object by id?
- [ ] SQL injection: quote/double-quote/numeric probes on every input.
- [ ] XSS: reflected and stored, in every rendered field.
- [ ] Command injection: inputs that feed system utilities.
- [ ] CSRF: state-changing requests without an anti-CSRF token.
- [ ] (also consider) directory traversal, XXE, SSTI, SSRF, CORS.

## 4. Chaining
- [ ] For each finding, ask: what does this unlock for the next step?
- [ ] Draw the chain: info disclosure -> IDOR -> SQLi -> creds -> RCE.
- [ ] Draw the client-side chain: stored XSS -> forced admin action.

## 5. Post-exploitation (web context)
- [ ] With admin access, enumerate admin-only features.
- [ ] With RCE, confirm which user you run as and what you can read.
- [ ] Capture only what proves impact; do not trash the target.

## 6. Reporting
- [ ] One finding per issue: title, severity (CVSS), evidence, remediation.
- [ ] Executive summary in plain language.
- [ ] Reproduction steps someone else could follow.
- [ ] Deliverable saved as `report.md` (use `report-template.md`).
