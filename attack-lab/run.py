"""Attack the naive search end to end: real client, real server, real emails.

The victim uploads 5,000 emails and searches. The server is honest but curious: it keeps its
own data and a record of searches, and gets emails of its choice into the victim's inbox.
Scores come from comparing its guesses with what the victim really typed.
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
PORT = 8097
VOCABULARY = 3000
SEARCHES = 500


def cli(*args):
    command = [BIN / "drive-cli", "--server", f"http://127.0.0.1:{PORT}", "--key", "drive.key", *args]
    done = subprocess.run(command, cwd=RUN, capture_output=True, encoding="utf-8")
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
    return {"recovered": right / len(truth), "wrong": wrong / len(truth), "searches": len(truth)}


def main():
    shutil.rmtree(RUN, ignore_errors=True)
    RUN.mkdir(parents=True)
    server = subprocess.Popen(
        [BIN / "drive-server", "--data", RUN / "server", "--port", str(PORT), "--curious"],
        stdout=subprocess.DEVNULL,
    )
    try:
        results = experiment()
    finally:
        server.kill()
        server.wait()
    (LAB / "results.json").write_text(json.dumps(results, indent=2) + "\n", newline="\n")
    print(json.dumps(results, indent=2))


def experiment():
    time.sleep(1)
    cli("init")

    # Victim: upload the mailbox.
    started = time.time()
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda d: cli("put", "--naive-index", d), sorted((DATA / "victim").iterdir())))
    upload_seconds = time.time() - started

    victim, aux = keywords(DATA / "victim"), keywords(DATA / "aux")
    common = most_common(victim)
    words = random.Random("searches").choices(list(common), weights=common.values(), k=SEARCHES)

    # Victim: search once, before the attacker sends anything.
    cli("search", *words)
    db = sqlite3.connect(RUN / "server" / "drive.db")
    first = [t for (t,) in db.execute("SELECT token FROM seen_searches ORDER BY seq")]
    victim_entries = [t for (t,) in db.execute("SELECT token FROM naive_index")]
    count_score = count_attack(db, victim, common, first, words)

    # Attacker: send emails, once knowing the victim's 3,000 common words (the paper's
    # assumption) and once guessing them from other people's mail.
    plans = {}
    for name, vocabulary in {"known words": common, "guessed words": most_common(aux)}.items():
        codes, mails = attacks.write_injection(list(vocabulary), name)
        inbox = RUN / name.replace(" ", "-")
        inbox.mkdir()
        for i, mail in enumerate(mails):
            (inbox / f"{i:02}.eml").write_bytes(mail)
        before = attacks.entries_per_file(db)
        cli("put", "--naive-index", inbox)  # the victim imports their mail
        word_counts = [len(w) for w in keywords(inbox).values()]
        plans[name] = codes, attacks.find_injected(db, before, word_counts)

    out = {}
    for name, (codes, injected) in plans.items():
        # Adaptive: replay the searches seen before the injection. Nothing is searched again.
        out[name] = {
            "emails sent": len(injected),
            "adaptive, before any repeat": score(
                attacks.recover_by_injection(db, injected, codes, first), words
            ),
        }
        read = attacks.recover_by_injection(db, injected, codes, victim_entries)
        out[name]["victim's index entries decoded without any search"] = round(
            sum(w is not None for w in read) / len(read), 3
        )

    # Victim: search again. Non-adaptive: the emails were planted first.
    cli("search", *words)
    second = [
        t for (t,) in db.execute("SELECT token FROM seen_searches ORDER BY seq LIMIT -1 OFFSET ?", (SEARCHES,))
    ]
    for name, (codes, injected) in plans.items():
        out[name]["non-adaptive"] = score(
            attacks.recover_by_injection(db, injected, codes, second), words
        )
    return {
        "scheme": "naive",
        "emails": len(victim),
        "vocabulary": VOCABULARY,
        "index entries": len(victim_entries),
        "upload seconds": round(upload_seconds),
        "file injection": out,
        "count attack, attacker has every email": count_score,
    }


def count_attack(db, victim, common, tokens, words):
    """Run our Count attack, and save its input so leaker_check.py can run LEAKER's."""
    distinct = {t: w for t, w in zip(tokens, words)}
    file_bit, seen = {}, []
    for token in distinct:
        files = db.execute("SELECT file FROM naive_index WHERE token = ?", (token,))
        seen.append(sum(1 << file_bit.setdefault(f, len(file_bit)) for (f,) in files))
    known = dict.fromkeys(common, 0)
    for i, mail_words in enumerate(victim.values()):
        for w in mail_words:
            if w in known:
                known[w] |= 1 << i
    guesses = attacks.recover_by_count(seen, known)
    saved = {"seen": [hex(s) for s in seen], "known": {w: hex(d) for w, d in known.items()}}
    saved |= {"ours": guesses, "truth": list(distinct.values())}
    (RUN / "count.json").write_text(json.dumps(saved), encoding="utf-8")
    return score(guesses, list(distinct.values()))


if __name__ == "__main__":
    main()
