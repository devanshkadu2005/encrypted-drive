"""The attacks. These functions get only what the attacker has: the server's own data,
the emails the attacker wrote, and the outside knowledge named in each docstring."""

import random
from collections import Counter

WORDS_PER_LINE = 12


def write_injection(vocabulary, seed):
    """File injection (Zhang, Katz, Papamanthou 2016). Give every word a distinct non-zero
    binary code; email i contains the words whose bit i is 1. Whichever of these emails match
    a search then spell out the code of the searched word.

    Codes are random so that each email also has its own number of words. The server sees that
    number on upload, which is how it recognises its emails among the encrypted files.
    """
    rng = random.Random(seed)
    bits = len(vocabulary).bit_length()
    while True:
        codes = rng.sample(range(1, 2**bits), len(vocabulary))
        mails = [[w for w, c in zip(vocabulary, codes) if c >> i & 1] for i in range(bits)]
        if len({len(m) for m in mails}) == bits:
            return dict(zip(codes, vocabulary)), [as_email(m) for m in mails]


def as_email(words):
    # The subject must add no searchable word of its own, or that word's code breaks.
    lines = [" ".join(words[i : i + WORDS_PER_LINE]) for i in range(0, len(words), WORDS_PER_LINE)]
    return (
        "From: news@outside.example\nSubject: Re:\nMIME-Version: 1.0\n"
        "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n"
        + "\n".join(lines)
        + "\n"
    ).encode()


class NaiveView:
    """What the server sees under the naive scheme: which token belongs to which file."""

    name = "naive"

    def __init__(self, db):
        self.db = db

    def rows(self):
        """(entry, group): a group is the smallest set of entries the server can tell apart."""
        return self.db.execute("SELECT token, file FROM naive_index").fetchall()

    def searches(self):
        """Every search so far, as the list of entries it asked for."""
        rows = self.db.execute("SELECT token FROM seen_naive_searches ORDER BY seq")
        return [[token] for (token,) in rows]

    def entries(self):
        return [entry for entry, _ in self.rows()]

    def groups(self):
        return Counter(group for _, group in self.rows())


class MitraView(NaiveView):
    """Under Mitra: which address arrived in which upload. Files are not visible."""

    name = "mitra"

    def rows(self):
        return self.db.execute("SELECT address, upload FROM seen_entries").fetchall()

    def searches(self):
        searches = {}
        for search, address in self.db.execute("SELECT search, address FROM seen_lookups ORDER BY seq"):
            searches.setdefault(search, []).append(address)
        return list(searches.values())


def find_injected(view, before, sizes):
    """Find the group each injected email became: it arrived after the emails were sent, and
    has the right number of entries. `before` is view.groups() at sending time."""
    found, groups = [], view.groups()
    for size in sizes:
        matches = [g for g, n in groups.items() if n == size and g not in before]
        if len(matches) != 1:
            raise RuntimeError(f"{len(matches)} new groups have {size} entries; use another seed")
        found.append(matches[0])
    return found


def recover_by_injection(view, injected, code_to_word, searches):
    """Read each search's code off the injected groups. None if it matches no planted word."""
    bit = {group: 1 << i for i, group in enumerate(injected)}
    codes = {}
    for entry, group in view.rows():
        if group in bit:
            codes[entry] = codes.get(entry, 0) | bit[group]
    out = []
    for entries in searches:
        code = 0
        for entry in entries:
            code |= codes.get(entry, 0)
        out.append(code_to_word.get(code))
    return out


def recover_by_upload_counts(view, searches, uploads, vocabulary):
    """Count attack on Mitra, where the server cannot tell files apart but still sees how many
    entries of each upload a search asks for. Assumes the attacker has every email and knows
    which were uploaded together.

    uploads: for each upload, the list of its emails' words.
    """
    group_of = {}
    for i, mails in enumerate(uploads):
        size = sum(map(len, mails))
        matches = [g for g, n in view.groups().items() if n == size]
        if len(matches) != 1:
            raise RuntimeError(f"{len(matches)} uploads have {size} entries")
        group_of[matches[0]] = i
    known = {w: [0] * len(uploads) for w in vocabulary}
    for i, mails in enumerate(uploads):
        for word in (w for mail in mails for w in mail if w in known):
            known[word][i] += 1
    words = {}
    for word, counts in known.items():
        words.setdefault(tuple(counts), []).append(word)

    upload_of = {entry: group_of.get(group) for entry, group in view.rows()}
    out = []
    for entries in searches:
        counts = Counter(upload_of[e] for e in entries)
        fits = words.get(tuple(counts[i] for i in range(len(uploads))), [])
        out.append(fits[0] if len(fits) == 1 else None)
    return out


def recover_by_count(results, known):
    """Basic Count attack (Cash et al. 2015). Needs no injection, but assumes the attacker
    already has a plaintext copy of every email.

    results: one set of files per distinct search, as a bit mask, seen by the server.
    known: word -> the emails containing it, as a bit mask.
    """
    by_size = {}
    for word, docs in known.items():
        by_size.setdefault(docs.bit_count(), []).append(word)
    candidates = [by_size.get(r.bit_count(), []) for r in results]
    solved = {i: c[0] for i, c in enumerate(candidates) if len(c) == 1}
    while True:
        before = len(solved)
        for i, r in enumerate(results):
            if i in solved:
                continue
            used = set(solved.values())
            fits = [
                w
                for w in candidates[i]
                if w not in used
                and all(
                    (r & results[j]).bit_count() == (known[w] & known[v]).bit_count()
                    for j, v in solved.items()
                )
            ]
            if len(fits) == 1:
                solved[i] = fits[0]
        if len(solved) == before:
            return [solved.get(i) for i in range(len(results))]
