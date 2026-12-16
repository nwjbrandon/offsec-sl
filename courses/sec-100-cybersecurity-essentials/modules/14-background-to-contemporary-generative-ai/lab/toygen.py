#!/usr/bin/env python3
"""toygen.py - a tiny, fully offline "language model" for building intuition.

This is NOT a real LLM. It is the smallest thing that still shows the moving
parts the content section talks about: a *tokenizer* that chops text into
tokens, a *model* trained on a fixed corpus (counting which token tends to
follow which), and *generation* that extends a prompt one token at a time with
a *temperature* knob. No neural network, no maths beyond counting, no network
access - everything runs from the Python standard library.

The point is to feel, in a few lines you can read, why:
  * text has to be turned into tokens before a model can work with it,
  * "training" here just means counting what follows what,
  * generation is next-token prediction repeated in a loop,
  * temperature 0 is deterministic (always the most likely token) while a
    higher temperature makes the output more random (and more surprising).

Usage:
    python3 -I toygen.py --mode tokenize --text "Prompt injection is a risk."
    python3 -I toygen.py --mode generate --seed "prompt injection" --max 12 --temp 0
    python3 -I toygen.py --mode generate --seed "prompt injection" --max 12 --temp 1.2 --rng 7

Run with -I (isolated mode) because it may sit next to files you downloaded.
"""
import argparse
import math
import random
import re
import sys

# ---------------------------------------------------------------------------
# The training corpus. "Training" this toy model just means counting which
# token follows which across these sentences. It is deliberately small and
# repetitive so the most-likely continuations are easy to predict by eye.
# ---------------------------------------------------------------------------
CORPUS = """
Prompt injection is a risk . Prompt injection is a risk that defenders must understand .
A large language model predicts the next token . A large language model predicts the next token again and again .
Generative ai can help defenders triage alerts . Generative ai can help attackers write phishing emails .
Always validate the output of a model . Always validate the output before you trust it .
Never paste secrets into a prompt . Never paste secrets into a chatbot you do not control .
Retrieval augmented generation adds context from your own documents . Retrieval augmented generation grounds the model in facts .
An agent can call tools . An agent can call tools and take actions on your behalf .
Hallucination means the model is confident and wrong . Hallucination means you must verify every claim .
The context window is the model short term memory . The context window is limited in size .
"""


def tokenize(text):
    """Split text into lowercase word and punctuation tokens.

    Real tokenizers split into sub-word pieces using a learned vocabulary;
    this one keeps it readable: words become tokens and each of . , ! ? is
    its own token. That is enough to see that models work on tokens, not raw
    characters, and that one 'word' is roughly one token here.
    """
    return re.findall(r"[a-z0-9']+|[.,!?]", text.lower())


def train(corpus):
    """Build a bigram model: for each token, count the tokens that follow it.

    Returns a dict mapping token -> {next_token: count}. This counting *is*
    the entire 'training' step for this toy model.
    """
    model = {}
    toks = tokenize(corpus)
    for cur, nxt in zip(toks, toks[1:]):
        model.setdefault(cur, {})
        model[cur][nxt] = model[cur].get(nxt, 0) + 1
    return model


def next_token(model, context_token, temperature, rng):
    """Predict the token after context_token.

    temperature == 0  -> greedy / deterministic: return the most frequent
                         follower (ties broken alphabetically so the result is
                         reproducible). This is the 'always most likely' path.
    temperature  > 0  -> sample from the followers. Counts are turned into
                         probabilities, sharpened or flattened by temperature,
                         then one token is drawn at random. Higher temperature
                         == flatter == more surprising output.
    """
    followers = model.get(context_token)
    if not followers:
        return None  # dead end: this token was never seen mid-sentence

    items = sorted(followers.items())  # stable, alphabetical base order
    if temperature <= 0:
        # Greedy: highest count wins; alphabetical tiebreak from the sort above.
        return max(items, key=lambda kv: kv[1])[0]

    # Temperature sampling. Treat counts as unnormalised scores, apply
    # temperature in log-space the way real samplers do, then normalise.
    toks = [t for t, _ in items]
    logits = [math.log(c) / temperature for _, c in items]
    m = max(logits)
    weights = [math.exp(l - m) for l in logits]
    return rng.choices(toks, weights=weights, k=1)[0]


def generate(model, seed, max_tokens, temperature, rng):
    """Extend the seed prompt one token at a time (the generation loop)."""
    out = tokenize(seed)
    if not out:
        return []
    for _ in range(max_tokens):
        nxt = next_token(model, out[-1], temperature, rng)
        if nxt is None:
            break
        out.append(nxt)
    return out


def detokenize(tokens):
    """Join tokens back into readable text (no space before punctuation)."""
    s = ""
    for t in tokens:
        if t in ".,!?" or not s:
            s += t
        else:
            s += " " + t
    return s


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    p = argparse.ArgumentParser(description="Tiny offline toy text generator.")
    p.add_argument("--mode", choices=["tokenize", "generate"], required=True)
    p.add_argument("--text", default="", help="text to tokenize (tokenize mode)")
    p.add_argument("--seed", default="", help="seed prompt (generate mode)")
    p.add_argument("--max", type=int, default=12, help="max tokens to generate")
    p.add_argument("--temp", type=float, default=0.0, help="temperature (0 = greedy)")
    p.add_argument("--rng", type=int, default=0, help="random seed for sampling")
    args = p.parse_args(argv)

    model = train(CORPUS)

    if args.mode == "tokenize":
        toks = tokenize(args.text)
        print("tokens (%d):" % len(toks))
        print(toks)
        return 0

    # generate
    rng = random.Random(args.rng)
    toks = generate(model, args.seed, args.max, args.temp, rng)
    if not toks:
        print("empty seed - give --seed some words that appear in the corpus.")
        return 1
    print(detokenize(toks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
