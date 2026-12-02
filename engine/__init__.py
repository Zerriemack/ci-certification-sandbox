"""Synthetic toy engine for CI experiments. Not a real product."""
import json, os
BEHAVIOUR = 3          # change this number to make an "engine change"


def score(values):
    mode = os.environ.get("TOY_MODE", "")
    bonus = 1 if mode.strip() == "on" else 0
    return sum(values) * BEHAVIOUR + bonus


def load_package(path):
    with open(path) as fh:
        return json.load(fh)
