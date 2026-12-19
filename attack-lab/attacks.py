"""The attacks. These functions get only what the attacker has: the server's own data,
the emails the attacker wrote, and the outside knowledge named in each docstring."""

import random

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


def entries_per_file(db):
    return dict(db.execute("SELECT file, count(*) FROM naive_index GROUP BY file"))


def find_injected(db, before, word_counts):
    """Match each injected email to its encrypted file: it arrived after the emails were sent,
    and has the right number of index entries. `before` is entries_per_file at sending time."""
    found = []
    for n in word_counts:
        files = [f for f, count in entries_per_file(db).items() if count == n and f not in before]
        if len(files) != 1:
            raise RuntimeError(f"{len(files)} new files have {n} words; use another seed")
        found.append(files[0])
    return found


def recover_by_injection(db, injected, code_to_word, tokens):
    """Read each token's code off the injected files. None if the word was not planted."""
    bit = {file: 1 << i for i, file in enumerate(injected)}
    codes = {}
    for token, file in db.execute("SELECT token, file FROM naive_index"):
        if file in bit:
            codes[token] = codes.get(token, 0) | bit[file]
    return [code_to_word.get(codes.get(token)) for token in tokens]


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
