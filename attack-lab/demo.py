"""The whole project in a minute: `make demo`. Uses made-up emails, so it needs no download.

Real client, real server, real attacks. It stops with an error if a result differs from what
the README claims. The numbers in the README come from run.py, which uses real emails.
"""

import random
import shutil
import sqlite3
import subprocess
import time

import attacks
from run import BIN, DATA, cli, keywords, most_common, score

DIR = DATA / "demo"
PORT = 8099
SECRETS = ["pipeline", "merger", "lawsuit", "salary", "resign"]
# At least six letters, so that none turns up in random bytes by chance, and none that the
# server's own table definitions contain ("record").
WORDS = SECRETS + """
    account agenda agreement airport analyst annual approve balance branch budget calendar
    campaign capacity client coffee committee company compare complete computer conference
    confirm contract corporate credit customer deadline deliver demand deposit director
    discount document driver economy electric employee energy engineer estimate evening
    exchange expense export factory family finance flight folder forecast freight friday
    garden generator guarantee harbour highway holiday import income industry inspect
    insurance interest interview inventory invoice journey kitchen lawyer leather lecture
    ledger letter library license logistics machine manager market material meeting message
    minister monday morning mortgage network notice october office operator option orange
    package partner passport password payment pension permit planning platform policy
    portfolio position printer product profit project proposal protest purchase quality
    quarter railway receipt refund region reminder repair report request reserve results
    revenue review sample saturday schedule science secretary security service settle
    shipment signature station statement storage strategy sunday supplier survey system
    target tariff thursday ticket tomorrow trading traffic training transfer transport
    travel treasury tuesday turbine update vacation vendor village visitor voltage warehouse
    warranty wednesday weekend window winter workshop yesterday
""".split()


def step(text):
    print(f"\n== {text}", flush=True)


def check(ok, text):
    print(("ok    " if ok else "WRONG ") + text, flush=True)
    if not ok:
        raise SystemExit(1)


def run(user, *args, **kwargs):
    return cli("--key", DIR / f"{user}.key", *args, cwd=DIR, **kwargs)


def write_mails(folder):
    rng = random.Random("demo")
    folder.mkdir(parents=True)
    for i in range(1000):
        body = " ".join(rng.sample(WORDS, 25))
        mail = f"From: friend@example.com\nSubject: {' '.join(rng.sample(WORDS, 2))}\n\n{body}\n"
        (folder / f"{i:04}.eml").write_text(mail, encoding="utf-8")


def found_in(folder, words):
    """The words that can be read in any file below the folder."""
    data = [p.read_bytes() for p in folder.rglob("*") if p.is_file()]
    return [w for w in words if any(w.encode() in d for d in data)]


def percent(guesses):
    return f"{score(guesses, SECRETS)['recovered']:.0%}"


def demo(db):
    step("1. Store 1,000 made-up emails")
    write_mails(DIR / "mail")
    start = time.perf_counter()
    run("alice", "put", "mail")
    print(f"      encrypted, indexed and uploaded in {time.perf_counter() - start:.1f} s")
    run("naive", "put", "--naive-index", "mail")
    run("mitra", "put", "--index-on-server", "mail")
    print("      and for two other users, who let the server search: with the weak index most people")
    print("      would build, and with Mitra")

    step("2. Look at everything the server stored")
    check(found_in(DIR / "mail", WORDS) == WORDS, "the words are readable in the emails")
    check(not found_in(DIR / "server", WORDS), "none of them is readable in the server's files")
    address, value = db.execute("SELECT address, value FROM mitra_index LIMIT 1").fetchone()
    print(f"      one entry of the Mitra index: {address.hex()} -> {value.hex()}")

    step('3. Search for "pipeline"')
    start = time.perf_counter()
    names = run("alice", "search", "pipeline").splitlines()[1:]
    took = time.perf_counter() - start
    expected = [n for n, words in keywords(DIR / "mail").items() if "pipeline" in words]
    check(len(names) == len(expected) > 0, f"{len(names)} emails found in {took * 1000:.0f} ms, starting the program included")
    check(not attacks.MitraView(db).searches(), "it happened on this device: the server saw no search")

    step("4. Attack: suppose the server does the searching, and wants to know the words")
    vocabulary = list(most_common(keywords(DIR / "mail")))
    results = []
    for user, put, search, view in (
        ("naive", ["--naive-index"], ["--naive-index"], attacks.NaiveView(db)),
        ("mitra", ["--index-on-server"], ["--on-server"], attacks.MitraView(db)),
    ):
        earlier = len(view.searches())
        run(user, "search", *search, *SECRETS)
        searches = view.searches()[earlier:]

        codes, mails = attacks.write_injection(vocabulary, "demo")
        inbox = DIR / f"inbox-{user}"
        inbox.mkdir()
        before = view.groups()
        for i, mail in enumerate(mails):
            (inbox / f"{i:02}.eml").write_bytes(mail)
            run(user, "put", *put, inbox / f"{i:02}.eml")
        sizes = [len(w) for w in keywords(inbox).values()]
        injected = attacks.find_injected(view, before, sizes)
        past = attacks.recover_by_injection(view, injected, codes, searches)

        earlier = len(view.searches())
        run(user, "search", *search, *SECRETS)
        repeated = attacks.recover_by_injection(view, injected, codes, view.searches()[earlier:])
        results.append((percent(past), percent(repeated)))

    print(f"      After the searches, an outsider sends each user {len(mails)} emails with chosen words.")
    print("      Searches the server then works out:    weak search   Mitra")
    print(f"        searches made before those emails      {results[0][0]:>9}   {results[1][0]:>5}")
    print(f"        the same searches, made again          {results[0][1]:>9}   {results[1][1]:>5}")
    check(results == [("100%", "100%"), ("0%", "100%")], "Mitra protects past searches, and only those")

    step("5. Share a space with bob, then revoke him")
    for name in ("before", "after"):
        (DIR / f"{name}.txt").write_text(f"{name} pipeline")
    run("alice", "create", "trip")
    run("alice", "--space", "trip", "put", "before.txt")
    run("alice", "share", "trip", "bob", stdin="yes\n")
    bob = ["--space", "alice/trip"]
    check("before.txt" in run("bob", *bob, "search", "pipeline"), "bob can search and read it")
    run("alice", "revoke", "trip", "bob", stdin="yes\n")
    run("alice", "--space", "trip", "put", "after.txt")
    try:
        run("bob", *bob, "ls")
        refused = False
    except RuntimeError as error:
        refused = True
        print(f"      bob now gets: {str(error).strip().splitlines()[0]}")
    check(refused, "bob is locked out")
    print("      Even with a copy of the whole server bob can't read new files. A test checks that:")
    print("      a_revoked_member_with_a_full_server_copy_reads_nothing_new")
    print("\nAll of it worked. What still leaks: docs/LEAKAGE.md")


def main():
    shutil.rmtree(DIR, ignore_errors=True)
    DIR.mkdir(parents=True)
    command = [BIN / "drive-server", "--data", DIR / "server", "--port", str(PORT)]
    server = subprocess.Popen([*command, "--curious", "--allow-signup"], stdout=subprocess.DEVNULL)
    try:
        time.sleep(1)
        for user in ("alice", "naive", "mitra", "bob"):
            run(user, "register", user, "--server", f"http://127.0.0.1:{PORT}", stdin="only for this demo\n")
        demo(sqlite3.connect(DIR / "server" / "drive.db"))
    finally:
        server.kill()
        server.wait()


if __name__ == "__main__":
    main()
