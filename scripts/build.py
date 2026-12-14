"""Build the offsec-sl self-study tree from scraped OffSec course pages.

usage: python3 -I build.py <scratch_dir> <out_dir>
"""
import json, re, html, os, sys, shutil, datetime

SCR, OUT = sys.argv[1], sys.argv[2]
SCRAPED = "2026-12-14"
CODES = ["sec-100", "pen-103", "pen-200", "pen-210", "pen-300", "web-200", "web-300",
         "exp-301", "exp-401", "soc-200", "ir-200", "th-200", "sjd-100", "ai-300"]


def slug(s):
    s = s.lower().replace("&", "and")
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s[:60].rstrip("-")


def clean(s):
    return re.sub(r"\s+", " ", s or "").strip()


def visible_lines(path):
    s = open(path, encoding="utf-8").read()
    s = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", s, flags=re.S)
    s = re.sub(r"<astro-island[^>]*>", "\n", s)
    t = html.unescape(re.sub(r"<[^>]+>", "\n", s))
    t = t.replace("\\n", "\n").replace("\\t", " ")
    return [clean(l) for l in t.split("\n") if clean(l) and not l.strip().startswith('"]}')]


def portable_to_md(blocks):
    out, prev_list = [], False
    for b in blocks or []:
        if b.get("_type") != "block":
            continue
        text = "".join(c.get("text", "") for c in b.get("children", []))
        text = clean(text)
        if not text:
            continue
        style, li = b.get("style", "normal"), b.get("listItem")
        if li:
            out.append(("1. " if li == "number" else "- ") + text)
            prev_list = True
            continue
        if prev_list:
            out.append("")
        prev_list = False
        if style in ("h1", "h2", "h3", "h4"):
            out.append("#" * (int(style[1]) + 2) + " " + text + "\n")
        else:
            out.append(text + "\n")
    return "\n".join(out).strip() + "\n"


def section(lines, start_pred, stop_pred):
    out, on = [], False
    for l in lines:
        if not on and start_pred(l):
            on = True
            continue
        if on and stop_pred(l):
            break
        if on:
            out.append(l)
    return out


def join_fragments(lines):
    """Re-join text split by inline tags (links, <strong>) into paragraphs."""
    paras = []
    for l in lines:
        if paras and (l[0].islower() or l[0] in ",.;:)" or paras[-1].endswith(("(", "the", "our", "a", "and"))):
            sep = "" if l[0] in ",.;:)" else " "
            paras[-1] += sep + l
        else:
            paras.append(l)
    return paras


def parse_faq(lines, code):
    code_u = code.upper()
    body = section(lines, lambda l: l == f"{code_u} FAQ",
                   lambda l: l.startswith(("Instructor led live training", "Get the latest updates",
                                           "Are you ready to", "Start learning with OffSec")))
    body = join_fragments(body)
    faqs, cur = [], None
    for l in body:
        if l.endswith("?") and len(l) < 160 and l[0].isupper():
            cur = {"q": l, "a": []}
            faqs.append(cur)
        elif cur is not None:
            cur["a"].append(l)
    return faqs


def parse_faq_islands(raw_html):
    """EXP-401 renders FAQ items as islands whose answer HTML lives in props."""
    faqs = []
    for m in re.finditer(r'<astro-island[^>]*component-url="[^"]*FAQ[^"]*"[^>]*props=\'([^\']*)\'', raw_html):
        p = json.loads(html.unescape(m.group(1)))
        flat = json.dumps(p)
        q = re.search(r'"(question|title|heading)":\s*\[0,\s*"([^"]+)"', flat)
        a = re.search(r'"(answer|content|body)":\s*\[0,\s*"((?:[^"\\]|\\.)*)"', flat)
        if q and a:
            ans = json.loads('"' + a.group(2) + '"')
            ans = html.unescape(re.sub(r"<[^>]+>", "\n", ans))
            faqs.append({"q": clean(q.group(2)),
                         "a": join_fragments([clean(x) for x in ans.split("\n") if clean(x)])})
    return faqs

from html.parser import HTMLParser


class _MD(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out, self.lists, self.href = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("ul", "ol"):
            self.lists.append([tag, 0]); self.out.append("\n")
        elif tag == "li":
            l = self.lists[-1] if self.lists else ["ul", 0]
            l[1] += 1
            ind = "  " * (len(self.lists) - 1)
            self.out.append(f"\n{ind}" + (f"{l[1]}. " if l[0] == "ol" else "- "))
        elif tag in ("p", "div"):
            self.out.append("\n\n")
        elif tag == "br":
            self.out.append("\n")
        elif tag in ("strong", "b"):
            self.out.append("**")
        elif tag == "a":
            self.href = a.get("href"); self.out.append("[")

    def handle_endtag(self, tag):
        if tag in ("ul", "ol"):
            self.lists and self.lists.pop(); self.out.append("\n\n")
        elif tag in ("strong", "b"):
            self.out.append("**")
        elif tag == "a":
            h = self.href or ""
            if h.startswith("/"):
                h = "https://www.offsec.com" + h
            self.out.append(f"]({h})" if h else "]")

    def handle_data(self, d):
        self.out.append(re.sub(r"\s+", " ", d))


def html_to_md(h):
    p = _MD(); p.feed(h.replace("\\n", " ").replace("\\t", " ")); p.close()
    t = "".join(p.out)
    t = re.sub(r"\*\*\s*\*\*", "", t)
    t = re.sub(r"\[\s+", "[", t); t = re.sub(r"\s+\]", "]", t)
    t = re.sub(r"[ \t]+\n", "\n", t); t = re.sub(r"\n[ \t]+(?![-\d])", "\n", t)
    t = re.sub(r"(\n- |\n\d+\. )\s+", r"\1", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def parse_faq_html(raw):
    faqs = []
    for m in re.finditer(r'<summary[^>]*>.*?<p[^>]*>(.*?)</p>\s*</summary>\s*</details>\s*'
                         r'<div class="content[^"]*"[^>]*>\s*<div class="body[^"]*"[^>]*>(.*?)</div>\s*</div>\s*</li>',
                         raw, flags=re.S):
        faqs.append({"q": clean(html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))), "a": html_to_md(m.group(2))})
    return faqs


def parse_faq_islands(islands):
    return [{"q": clean(f["props"]["q"]), "a": html_to_md(f["props"]["a"])}
            for f in islands.get("FAQ", []) if "props" in f]


def h1_title(raw):
    m = re.search(r"<h1[^>]*>(.*?)</h1>", raw, flags=re.S)
    return clean(html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))) if m else None


def prereq_list(a):
    items = [x[2:].strip() for x in a.split("\n") if x.startswith("- ")]
    return items or [p.strip() for p in a.split("\n\n") if p.strip()]


def hero(lines, code):
    j = " \n ".join(lines)
    info = {}
    m = re.search(r"Train to become (.+?) certified", j)
    info["certification"] = m.group(1) if m else None
    m = re.search(r"Level \n (\d+)(?: \n \| \n ([^\n]+? of content))?", j)
    if m:
        info["level"] = m.group(1)
        info["content_hours"] = m.group(2)
    title_idx = next((i for i, l in enumerate(lines) if re.match(rf"{code.upper()}: ", l) and i > 15), None)
    info["title"] = lines[title_idx] if title_idx is not None else code.upper()
    # tagline: first long line after the level/hours block
    if title_idx is not None:
        for l in lines[title_idx + 1:title_idx + 10]:
            if len(l) > 60:
                info["tagline"] = l
                break
    return info


def exam_block(lines):
    blk = section(lines, lambda l: re.match(r"^Becoming .* certified$", l) is not None,
                  lambda l: l.startswith("$") or l.startswith("OffSec is trusted by") or l == "Exam Guide")
    return [l for l in blk if l not in ("Learn more", "Buy now")]


# ---------------------------------------------------------------- collect
courses = []
for code in CODES:
    raw = open(f"{SCR}/raw/{code}.html", encoding="utf-8").read()
    islands = json.load(open(f"{SCR}/json/{code}.json"))
    lines = visible_lines(f"{SCR}/raw/{code}.html")
    info = hero(lines, code)
    info["title"] = h1_title(raw) or info["title"]
    c = {"code": code.upper(), "url": f"https://www.offsec.com/courses/{code}/", **info}
    ov = islands.get("Overview")
    if ov:
        d = ov[0]["details"]
        c["overview_summary"] = clean(d.get("overviewSummary"))
        c["overview_md"] = portable_to_md(d.get("overviewContent"))
        c["objectives_summary"] = clean(d.get("objectivesSummary"))
        c["objectives"] = [clean(o) for o in d.get("objectives", [])]
        c["syllabus_summary"] = clean(d.get("syllabusSummary"))
        c["syllabus_pdf_url"] = (d.get("syllabus") or {}).get("url")
        c["modules"] = [{"title": clean(m["heading"]), "description": clean(m["body"])} for m in d["modules"]]
        c["syllabus_source"] = "official module list (course page + syllabus PDF)"
        c["faq"] = parse_faq_html(raw)
    else:  # EXP-401: in-person only, no Overview/Objectives/Syllabus tabs
        about = section(lines, lambda l: l == "OSEE", lambda l: l.startswith("Becoming"))
        about = join_fragments([l for l in about if l not in ("exam",)])
        c["overview_summary"] = clean(info.get("tagline"))
        c["overview_md"] = "\n\n".join(about) + "\n"
        c["objectives_summary"] = None
        c["objectives"] = []
        c["syllabus_summary"] = None
        c["syllabus_pdf_url"] = None
        topics = section(lines, lambda l: l.startswith("Topics covered in"), lambda l: l == "Exam Guide")
        c["modules"] = [{"title": t, "description": None} for t in topics]
        c["syllabus_source"] = ("'Topics covered' list only: EXP-401 is in-person only and OffSec publishes "
                                "no objectives or module syllabus")
        c["faq"] = parse_faq_islands(islands)
    c["exam"] = exam_block(lines)
    prereq = next((f for f in c["faq"] if "prerequisite" in f["q"].lower()), None)
    c["prerequisites"] = prereq_list(prereq["a"]) if prereq else []
    c["prerequisites_md"] = prereq["a"] if prereq else None
    c["dir"] = f"{code}-{slug(c['title'].split(': ', 1)[-1])}"
    for i, m in enumerate(c["modules"], 1):
        m["number"] = i
        m["dir"] = f"{i:02d}-{slug(m['title'])}"
    courses.append(c)


# ---------------------------------------------------------------- write
def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def w_if_absent(path, text):
    """Never clobber generated study content on a rebuild."""
    if not os.path.exists(path):
        w(path, text)


def placeholder(kind, c, m):
    return (f"<!-- STATUS: TODO -->\n"
            f"# {kind}: {m['title']}\n\n"
            f"Course: {c['code']}, Module {m['number']:02d}\n\n"
            f"_Not generated yet. See `module.json` and the root `AGENTS.md` for the spec._\n")


def bullets(xs):
    return "\n".join(f"- {x}" for x in xs) + "\n" if xs else "_None published._\n"


for c in courses:
    cdir = f"{OUT}/courses/{c['dir']}"
    meta_lines = [f"**Certification:** {c['certification'] or 'n/a'}",
                  f"**Level:** {c.get('level') or 'n/a'}"]
    if c.get("content_hours"):
        meta_lines.append(f"**Content:** {c['content_hours']}")
    meta_lines.append(f"**Source:** {c['url']} (scraped {SCRAPED})")

    syl = "\n".join(
        f"| {m['number']:02d} | [{m['title']}](modules/{m['dir']}/README.md) | {m['description'] or '_(no description published)_'} |"
        for m in c["modules"])
    faq_md = "\n".join(f"### {f['q']}\n\n" + f["a"] + "\n" for f in c["faq"]) or "_None._\n"
    readme = f"""# {c['title']}

{' · '.join(meta_lines)}

> {c.get('tagline') or ''}

## Overview

{c['overview_summary'] or ''}

{c['overview_md']}
## Objectives

{c['objectives_summary'] or '_OffSec does not publish learning objectives for this course._'}

{bullets(c['objectives']) if c['objectives'] else ''}
## Syllabus

{c['syllabus_summary'] or '_No syllabus summary published._'}

Source: {c['syllabus_source']}.{' Official PDF: `syllabus.pdf` (text in `syllabus.txt`).' if c['syllabus_pdf_url'] else ''}

| # | Module | Description |
|---|--------|-------------|
{syl}

## Prerequisites

{c['prerequisites_md'] or '_Not published._'}


## Exam

{bullets(c['exam']) if c['exam'] else '_n/a_'}

## FAQ (from course page)

{faq_md}"""
    w(f"{cdir}/README.md", readme)
    w(f"{cdir}/course.json", json.dumps({k: v for k, v in c.items() if k != "dir"}, indent=2, ensure_ascii=False))
    if c["syllabus_pdf_url"]:
        lc = c["code"].lower()
        shutil.copy(f"{SCR}/pdf/{lc}.pdf", f"{cdir}/syllabus.pdf")
        shutil.copy(f"{SCR}/pdf/{lc}.txt", f"{cdir}/syllabus.txt")

    for m in c["modules"]:
        mdir = f"{cdir}/modules/{m['dir']}"
        prev = c["modules"][m["number"] - 2]["title"] if m["number"] > 1 else None
        nxt = c["modules"][m["number"]]["title"] if m["number"] < len(c["modules"]) else None
        mj = {"course_code": c["code"], "course_title": c["title"], "certification": c["certification"],
              "level": c.get("level"), "module_number": m["number"], "module_title": m["title"],
              "module_description": m["description"], "previous_module": prev, "next_module": nxt,
              "course_objectives": c["objectives"], "course_overview_summary": c["overview_summary"],
              "course_prerequisites": c["prerequisites"], "syllabus_source": c["syllabus_source"],
              "source_url": c["url"]}
        w(f"{mdir}/module.json", json.dumps(mj, indent=2, ensure_ascii=False))
        w(f"{mdir}/README.md", f"""# {c['code']} · Module {m['number']:02d}: {m['title']}

**Official description:** {m['description'] or '_None published (topic area from the course page)._'}

Course: [{c['title']}](../../README.md) · Previous: {prev or '—'} · Next: {nxt or '—'}

## Course objectives (for context; OffSec does not map them to modules)

{bullets(c['objectives'])}
## Study files

| File | What it holds | Status |
|------|---------------|--------|
| [content.md](content.md) | Learning notes: concepts, walkthroughs, commands | TODO |
| [lab/README.md](lab/README.md) | Hands-on lab: setup and exercises | TODO |
| [answers/README.md](answers/README.md) | Worked solutions to the lab exercises | TODO |

## My progress

- [ ] Read content
- [ ] Built the lab
- [ ] Completed exercises without answers
- [ ] Checked against answers
""")
        w_if_absent(f"{mdir}/content.md", placeholder("Content", c, m))
        w_if_absent(f"{mdir}/lab/README.md", placeholder("Lab", c, m))
        w_if_absent(f"{mdir}/answers/README.md", placeholder("Answers", c, m))

# master data + index
w(f"{OUT}/courses.json", json.dumps({"scraped": SCRAPED, "source": "https://www.offsec.com/courses/",
                                     "courses": courses}, indent=2, ensure_ascii=False))
rows = "\n".join(
    f"| [{c['code']}](courses/{c['dir']}/README.md) | {c['title'].split(': ', 1)[-1]} | {c['certification'] or '—'} | {c.get('level') or '—'} | {len(c['modules'])} |"
    for c in courses)
total = sum(len(c["modules"]) for c in courses)
w(f"{OUT}/README.md", f"""# OffSec Self-Study

Self-study tree built from the public course pages at https://www.offsec.com/courses/ (scraped {SCRAPED}).
{len(courses)} courses, {total} modules. Each course folder has the official **Overview**, **Objectives** and **Syllabus**;
each module folder is a slot for generated learning content, a lab, and answers.

| Code | Course | Cert | Level | Modules |
|------|--------|------|-------|---------|
{rows}

## Layout

```
courses/<code>-<name>/
  README.md          Overview, Objectives, Syllabus, prerequisites, exam, FAQ
  course.json        same data, machine-readable
  syllabus.pdf/.txt  official syllabus PDF (all courses except EXP-401)
  modules/NN-<topic>/
    README.md        module brief + progress checklist
    module.json      context for the content agent
    content.md       learning notes        (generated)
    lab/README.md    hands-on lab          (generated)
    answers/README.md worked solutions     (generated)
courses.json         every course in one file
AGENTS.md            spec for the agent that writes content, labs and answers
PROGRESS.md          generation status per module (run scripts/status.py)
_sources/            raw scraped HTML, decoded page data, syllabus PDFs
scripts/             refresh.sh (re-scrape + rebuild), build.py, decode.py, status.py
```

Generated files start with `<!-- STATUS: TODO -->` until the agent fills them.

## Notes

- **EXP-401** is in-person only. OffSec publishes no objectives or module syllabus for it, so its modules are the
  four "Topics covered" areas from the course page.
- Course objectives are published per course, not per module; each module carries the full list for context.
- Re-running the scraper (`scripts/refresh.sh`) refreshes READMEs and JSON but never overwrites
  `content.md`, `lab/` or `answers/` once they exist.
""")
print(f"built {len(courses)} courses, {total} modules")
for c in courses:
    print(f"  {c['code']:8} {c['certification'] or '-':6} L{c.get('level') or '-':4} {c.get('content_hours') or '':18} "
          f"mods={len(c['modules']):2} obj={len(c['objectives']):2} faq={len(c['faq'])} prereq={len(c['prerequisites'])} exam={len(c['exam'])}")
