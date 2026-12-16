"""calc.py -- a small expression evaluator (Exercise 3 target source).

Reference material only. A SAST rule flagged "use of eval" here. Read carefully:
this uses ast.literal_eval, which only parses literals (numbers, strings, tuples,
lists, dicts) and cannot call functions or execute code.
"""
import ast


def evaluate_literal(text: str):
    # ast.literal_eval != eval. It refuses anything that is not a literal.
    return ast.literal_eval(text)
