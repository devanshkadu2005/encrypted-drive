"""Outside check: run LEAKER's own Count attack, unmodified, on what our server saw.

LEAKER has no file-injection attack, so it cannot check that one. It checks that the leakage
we extract is real and that our Count attack gives the same answer for every search.
"""

import json
import random
import sys
import types
from pathlib import Path

DATA = Path(__file__).parent / "data"
sys.path.insert(0, str(DATA / "LEAKER"))
# Importing LEAKER would otherwise download and compile an add-on for an unrelated attack.
sys.modules["leaker.pq-trees"] = types.ModuleType("leaker.pq-trees")
sys.modules["pqtree_cpp"] = types.SimpleNamespace(
    PQTree=None, PQNode=None, PQNodeArray=None, PQNodeDict=None
)

from leaker.attack.count import BasicCount  # noqa: E402

import attacks  # noqa: E402


class View:
    """The small part of LEAKER's Dataset that BasicCount uses, backed by bit masks."""

    def __init__(self, name, docs):
        self._name, self._docs = name, docs

    def name(self):
        return self._name

    def keywords(self):
        return set(self._docs)

    def has_extension(self, _):
        return True

    def get_extension(self, _):
        return self

    def co_occurrence(self, a, b):
        return (self._docs[a] & self._docs[b]).bit_count()


def main():
    saved = json.loads((DATA / "run" / "naive" / "count.json").read_text(encoding="utf-8"))
    known = {w: int(d, 16) for w, d in saved["known"].items()}
    searches = [(int(s, 16), w) for s, w in zip(saved["seen"], saved["truth"])]
    theirs = BasicCount(View("known", known))

    # With many searches the attack solves everything. With few it gets stuck on some, so
    # small samples also compare where the two versions give up.
    rng = random.Random("leaker")
    cases = [searches] + [rng.sample(searches, n) for n in (2, 5, 10, 20) for _ in range(25)]
    total = solved = differ = 0
    for case in cases:
        seen, truth = zip(*case)
        names = [f"search-{i}" for i in range(len(seen))]  # LEAKER is never given the words
        a = [g or None for g in theirs.recover(View("seen", dict(zip(names, seen))), names)]
        b = attacks.recover_by_count(seen, known)
        total += len(truth)
        solved += sum(g == t for g, t in zip(a, truth))
        differ += sum(x != y for x, y in zip(a, b))
    print(f"{len(cases)} cases, {total} searches: LEAKER recovered {solved}, ours differs on {differ}")
    sys.exit(bool(differ))


if __name__ == "__main__":
    main()
