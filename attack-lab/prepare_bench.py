"""Pick 100,000 distinct Enron emails, from every folder, for `cargo run --example bench`.

Writes data/bench/mail.pack. Each email is named after its subject, as a mail program would do,
so that searching names has a chance.
"""

import hashlib
import random
import re
import tarfile
from email.parser import BytesHeaderParser
from pathlib import Path

DATA = Path(__file__).parent / "data"
TOTAL = 100_000


def file_name(raw):
    subject = str(BytesHeaderParser().parsebytes(raw).get("Subject", ""))
    return re.sub(r"[^A-Za-z0-9 _-]+", " ", subject).strip()[:80] or "no subject"


def main():
    # Reservoir sampling: one pass, and only the chosen emails are kept in memory.
    rng, seen, chosen = random.Random("bench"), set(), []
    with tarfile.open(DATA / "enron" / "enron_mail_20150507.tar.gz", "r|gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            raw = tar.extractfile(member).read()
            body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")[2].strip()
            digest = hashlib.sha256(body).digest()
            if not body or digest in seen:
                continue
            seen.add(digest)
            if len(chosen) < TOTAL:
                chosen.append(raw)
            elif (i := rng.randrange(len(seen))) < TOTAL:
                chosen[i] = raw
    print(f"{len(seen)} distinct emails, {len(chosen)} chosen")
    rng.shuffle(chosen)  # so that the first 1,000 or 10,000 are a random sample too
    out = DATA / "bench"
    out.mkdir(parents=True, exist_ok=True)
    # One file, because 100,000 small ones are slow to create and to read.
    with open(out / "mail.pack", "wb") as pack:
        for i, raw in enumerate(chosen):
            for field in (f"{i:06} {file_name(raw)}.eml".encode(), raw):
                pack.write(len(field).to_bytes(4, "little") + field)


if __name__ == "__main__":
    main()
