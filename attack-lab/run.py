"""Attack both search schemes end to end: real client, real server, real emails.

The victim uploads 5,000 emails and searches. The server is honest but curious: it records
everything it receives, and gets emails of its choice into the victim's inbox. Scores come
from comparing its guesses with what the victim really typed.
"""

import json
import random
import shutil
import sqlite3
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import attacks

LAB = Path(__file__).parent
DATA, RUN = LAB / "data", LAB / "data" / "run"
BIN = LAB.parent / "target" / "release"
VOCABULARY = 3000
SEARCHES = 500
BATCH_FILES = 1000  # files per upload, as in drive-core


def cli(*args, cwd=LAB, stdin=""):
    command = [BIN / "drive-cli", *args]
    done = subprocess.run(command, cwd=cwd, input=stdin, capture_output=True, encoding="utf-8")
    if done.returncode:
        raise RuntimeError(done.stderr)
    return done.stdout


def keywords(path):
    """File -> words, from the real client, which is public code the attacker can run too."""
    lines = (line.split("\t") for line in cli("keywords", path).splitlines())
    return {name: words.split() for name, words in lines}


def most_common(mails):
    counts = Counter(w for words in mails.values() for w in words)
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:VOCABULARY])


def score(guesses, truth):
    right = sum(g == t for g, t in zip(guesses, truth))
    wrong = sum(g is not None and g != t for g, t in zip(guesses, truth))
    return {
        "recovered": round(right / len(truth), 3),
        "wrong": round(wrong / len(truth), 3),
        "searches": len(truth),
    }


class Experiment:
    def __init__(self, view, port, victim, aux):
        self.view, self.victim, self.aux = view, victim, aux
        self.dir = RUN / view.name
        self.dir.mkdir(parents=True)
        self.flags = ["--naive-index" if view.name == "naive" else "--index-on-server"]
        self.where = "--naive-index" if view.name == "naive" else "--on-server"
        self.port = port

    def cli(self, *args, **kwargs):
        return cli(*args, cwd=self.dir, **kwargs)

    def put(self, path):
        self.cli("put", *self.flags, path)

    def run(self):
        command = [BIN / "drive-server", "--data", self.dir / "server", "--port", str(self.port)]
        server = subprocess.Popen([*command, "--curious", "--allow-signup"], stdout=subprocess.DEVNULL)
        try:
            time.sleep(1)
            return self.attack()
        finally:
            server.kill()
            server.wait()

    def attack(self):
        # Victim: upload the mailbox, then search, before the attacker sends anything.
        url = f"http://127.0.0.1:{self.port}"
        self.cli("register", "victim", "--server", url, stdin="only for this lab\n")
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(self.put, sorted((DATA / "victim").iterdir())))
        common = most_common(self.victim)
        words = random.Random("searches").choices(list(common), weights=common.values(), k=SEARCHES)
        self.cli("search", self.where, *words)
        db = sqlite3.connect(self.dir / "server" / "drive.db")
        view = self.view(db)
        first = view.searches()
        entries = view.entries()
        count = self.count(view, common, first, words)

        # Attacker: send emails, once knowing the victim's 3,000 common words (the paper's
        # assumption) and once guessing them from other people's mail. They are spaced out,
        # so the victim's client uploads each one on its own.
        planted = {}
        for name, vocabulary in {"known words": common, "guessed words": most_common(self.aux)}.items():
            codes, mails = attacks.write_injection(list(vocabulary), name)
            inbox = self.dir / name.replace(" ", "-")
            inbox.mkdir()
            before = view.groups()
            for i, mail in enumerate(mails):
                path = inbox / f"{i:02}.eml"
                path.write_bytes(mail)
                self.put(path)
            sizes = [len(w) for w in keywords(inbox).values()]
            planted[name] = codes, attacks.find_injected(view, before, sizes)

        def recover(name, searches):
            codes, injected = planted[name]
            return attacks.recover_by_injection(view, injected, codes, searches)

        out = {name: {"emails planted": len(planted[name][1])} for name in planted}
        for name in planted:
            # The searches seen so far, with nothing searched again.
            out[name]["planted after the search"] = score(recover(name, first), words)
            read = recover(name, [[e] for e in entries])
            decoded = sum(w is not None for w in read) / len(read)
            out[name]["share of index decoded with no search"] = round(decoded, 3)

        # Victim: the same searches again.
        self.cli("search", self.where, *words)
        again = view.searches()[len(first) :]
        for name in planted:
            out[name]["planted before the search, or search repeated"] = score(
                recover(name, again), words
            )
        return {
            "index entries": len(entries),
            "file injection": out,
            "count attack, attacker has every email": count,
        }

    def count(self, view, common, searches, words):
        """The attacker has a plaintext copy of every email. Distinct searches only."""
        distinct = dict(zip(words, searches))
        truth, searches = list(distinct), list(distinct.values())
        if view.name == "naive":
            guesses = self.naive_count(view, common, searches, truth)
        else:
            uploads = []
            for folder in sorted((DATA / "victim").iterdir()):
                mails = [w for name, w in self.victim.items() if Path(name).parent == folder]
                uploads += [mails[i : i + BATCH_FILES] for i in range(0, len(mails), BATCH_FILES)]
            guesses = attacks.recover_by_upload_counts(view, searches, uploads, common)
        return score(guesses, truth)

    def naive_count(self, view, common, searches, truth):
        """Also saves the input, so leaker_check.py can run LEAKER's version on it."""
        file_bit, files_of = {}, {}
        for token, file in view.rows():
            files_of.setdefault(token, []).append(file_bit.setdefault(file, len(file_bit)))
        seen = [sum(1 << f for f in files_of.get(token, [])) for (token,) in searches]
        known = dict.fromkeys(common, 0)
        for i, mail_words in enumerate(self.victim.values()):
            for w in mail_words:
                if w in known:
                    known[w] |= 1 << i
        saved = {"seen": [hex(s) for s in seen], "known": {w: hex(d) for w, d in known.items()}}
        (self.dir / "count.json").write_text(json.dumps(saved | {"truth": truth}), encoding="utf-8")
        return attacks.recover_by_count(seen, known)


def main():
    shutil.rmtree(RUN, ignore_errors=True)
    victim, aux = keywords(DATA / "victim"), keywords(DATA / "aux")
    naive = Experiment(attacks.NaiveView, 8097, victim, aux)
    mitra = Experiment(attacks.MitraView, 8098, victim, aux)
    with ThreadPoolExecutor(2) as pool:
        runs = [pool.submit(e.run) for e in (naive, mitra)]
        results = {"emails": len(victim), "vocabulary": VOCABULARY}
        results |= {"naive": runs[0].result(), "mitra": runs[1].result()}
    (LAB / "results.json").write_text(json.dumps(results, indent=2) + "\n", newline="\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
