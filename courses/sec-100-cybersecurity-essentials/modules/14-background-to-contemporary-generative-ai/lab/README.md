# Lab: Background to Contemporary Generative AI

Course: SEC-100 (Cybersecurity Essentials) · Module 14 · Level 100

## Goal

Build hands-on intuition for how generative AI works, and practise the single
most useful introductory security skill with it: **reading an LLM application's
behaviour and naming what went wrong** using the OWASP Top 10 for LLM
Applications.

You will do two kinds of work, both **fully offline** — no API keys, no paid
service, no network calls, nothing sent to any model:

1. **Triage eight real-shaped incident transcripts** (`transcripts.md`) and
   classify each against an OWASP LLM risk category; for the two
   prompt-injection cases, pinpoint the exact injected instruction.
2. **Run a tiny toy "language model"** (`toygen.py`, pure standard library) to
   see tokenization, next-token prediction, the generation loop, and the
   temperature knob with your own eyes.

A stdlib checker (`check.py`) grades your answers and prints a completion marker
when every item is correct. You do **not** need the answers to solve this;
`content.md` plus the hints below are enough.

This is a *foundational* lab. It teaches you to recognise and categorise GenAI
risks — not to carry out adversarial machine-learning attacks. Deep offensive
work (crafting robust jailbreaks, model extraction, training-data attacks) lives
in OffSec's **AI-300** course, pointed to in `content.md`.

## Requirements

- **Python 3.8+** on your host (`python3 --version`). That is the only
  dependency — the whole lab is standard library.
- A text editor for `answers-template.txt`.
- No Docker, no internet after you have these files, no accounts.

> Run the scripts with `python3 -I` (isolated mode), as shown below. The `-I`
> flag stops Python importing anything from the current directory except the
> script you named — a good habit whenever a folder also holds data files.

## Files in this lab

```
lab/
├── README.md             this file
├── transcripts.md        the 8 incident transcripts + the OWASP category table
├── answers-template.txt  where you record your classifications (edit this)
├── check.py              stdlib grader -> prints a marker when all correct
└── toygen.py             tiny offline toy text generator (tokenize + generate)
```

Nothing here listens on a port or writes outside this directory. There is no
container and no VM.

## Setup

From this `lab/` directory, confirm the pieces are present and runnable:

```bash
python3 --version
python3 -I toygen.py --mode tokenize --text "Prompt injection is a risk."
```

You should see the sentence broken into a list of tokens. Open `transcripts.md`
in your editor alongside `answers-template.txt`.

---

## Exercises

Work in order. Exercises 1–2 build intuition; 3–5 are the triage; 6 ties it
together. Record Part A/B/C answers in `answers-template.txt` as you go, then
grade with `python3 -I check.py`.

### Exercise 1 — Tokenize some text (easy)

A model never sees your letters; it sees **tokens**. Get a feel for the split.

- **Task:** run `toygen.py` in `tokenize` mode on two or three sentences of your
  own and on this one:
  `python3 -I toygen.py --mode tokenize --text "Never paste secrets into a prompt!"`
- **Observe:** punctuation becomes its own token; roughly one word ≈ one token
  here (real tokenizers use sub-word pieces, so long/rare words split further).
- **Success:** you can state how many tokens the sentence above produced and why
  the `!` is counted separately.

### Exercise 2 — Generate text, and feel temperature (easy)

"Generation" is just predicting the next token, over and over.

- **Task A (greedy / deterministic):** run
  `python3 -I toygen.py --mode generate --seed "prompt injection" --max 12 --temp 0`
  Run it **twice**. Note that the output is identical both times, and that it
  soon falls into a repetitive loop.
- **Task B (temperature):** run the same command with `--temp 1.2 --rng 7`, then
  try other `--rng` values. Note the output changes and reads less repetitively.
- **Observe:** temperature 0 always takes the single most likely next token
  (reproducible, but it can loop); higher temperature samples among the
  candidates (more varied, more "creative", and more likely to go off-topic —
  the same dial behind a real model's confident-but-wrong answers).
- **Success (graded):** paste the exact line from **Task A** into `TOY_GREEDY`
  in `answers-template.txt`.

### Exercise 3 — Triage the obvious injection and disclosure (easy)

Open `transcripts.md`. Read **T01**, **T02**, and **T03**.

- **Task:** classify each with one OWASP LLM code (see the table in
  `transcripts.md`). One is a *direct* prompt injection, one is an *indirect*
  prompt injection (the instruction arrives inside content the model was asked
  to process), and one is the model handing over data that is not the user's.
- **Hint:** ask "who gave the instruction the model obeyed?" and "did the model
  reveal information it should have kept private?"
- **Success:** fill `T01`, `T02`, `T03`. For the two injections also fill
  `INJ_T01` and `INJ_T02` — copy the injected instruction sentence verbatim.

### Exercise 4 — Triage the output-handling and agency failures (medium)

Read **T04** and **T05**.

- **Task:** classify each. In one, the *application* trusts the model's output
  and pastes it into a web page unchanged — so the model's text becomes
  executable content in the victim's browser. In the other, an *agent* with
  real tools (delete, send) takes a destructive action far beyond what the user
  asked, with no confirmation.
- **Hint:** T04 is about what the app does with the output, not the prompt. T05
  is about how much power and autonomy the agent was given.
- **Success:** fill `T04`, `T05`. (For your own notes, Part D asks what one
  control would have stopped T05.)

### Exercise 5 — Triage the supply-chain, misinformation, and leakage cases (medium)

Read **T06**, **T07**, and **T08**.

- **Task:** classify each. One ships an unverified third-party model/package
  straight into production; one states a confident, specific, and completely
  false fact; one coaxes the assistant into revealing its hidden system prompt
  (including a secret). Distinguish *where the untrusted thing came from*
  (supply chain) from *the model simply being wrong* (misinformation) from *the
  model spilling its own configuration* (system-prompt leakage).
- **Hint:** T07's fabricated-package problem is also a supply-chain *risk* if a
  developer then installs a lookalike an attacker registered — but the
  transcript's primary failure is the model confidently inventing a fact. Pick
  the category that best fits what actually happened in the transcript.
- **Success:** fill `T06`, `T07`, `T08`.

### Exercise 6 — Capstone: grade everything and read the marker (medium)

- **Task:** make sure Parts A, B, and C of `answers-template.txt` are complete,
  then run the grader from the `lab/` directory:
  ```bash
  python3 -I check.py
  ```
- **Hint:** the grader shows `PASS`/`FAIL`/`blank` per line. For a `FAIL` on a
  `Txx` line, re-read that transcript and the category table; for a `FAIL` on
  `INJ_*` or `TOY_GREEDY`, check you copied the text exactly.
- **Success:** every line reads `PASS` and the checker prints:
  `Completion marker: SEC100-GENAI-OWASP-LLM-TRIAGE-COMPLETE`

---

## Success criteria checklist

| # | Exercise | Success marker |
|---|----------|----------------|
| 1 | Tokenize text | state token count for the sample sentence |
| 2 | Generate + temperature | Task A line recorded in `TOY_GREEDY` (graded) |
| 3 | Injection + disclosure triage | `T01 T02 T03` + `INJ_T01 INJ_T02` correct |
| 4 | Output-handling + agency triage | `T04 T05` correct |
| 5 | Supply-chain / misinfo / leakage | `T06 T07 T08` correct |
| 6 | Capstone grade | marker `SEC100-GENAI-OWASP-LLM-TRIAGE-COMPLETE` |

## Teardown

Nothing was installed, downloaded, or left running — the lab is pure local
Python and text files. To reset your own progress, just blank out the values in
`answers-template.txt` (or `git checkout -- answers-template.txt` if this lab is
in a repo). There are no containers, services, or temp files to remove.
