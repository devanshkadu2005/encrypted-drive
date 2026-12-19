"""Pick 5,000 sent Enron emails for the victim and 5,000 from other people for the attacker.

Reads the archive as a stream and writes only the chosen emails, to data/victim and data/aux.
"""

import hashlib
import random
import shutil
import tarfile
from pathlib import Path

DATA = Path(__file__).parent / "data"
PER_SIDE = 5000
SENT = {"sent", "sent_items", "_sent_mail"}


def main():
    pools, seen = {"victim": [], "aux": []}, set()
    with tarfile.open(DATA / "enron" / "enron_mail_20150507.tar.gz", "r|gz") as tar:
        for member in tar:
            parts = member.name.split("/")
            if not member.isfile() or len(parts) < 4 or parts[2] not in SENT:
                continue
            raw = tar.extractfile(member).read()
            body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")[2].strip()
            digest = hashlib.sha256(body).digest()
            if not body or digest in seen:  # many people kept copies in two folders
                continue
            seen.add(digest)
            # Split by person, so the attacker never holds the victim's own mail.
            side = "victim" if hashlib.sha256(parts[1].encode()).digest()[0] % 2 else "aux"
            pools[side].append((member.name, raw))

    for side, mails in pools.items():
        people = {name.split("/")[1] for name, _ in mails}
        print(f"{side}: {len(mails)} distinct sent emails from {len(people)} people")
        out = DATA / side
        shutil.rmtree(out, ignore_errors=True)
        chosen = random.Random(side).sample(sorted(mails), PER_SIDE)
        for i, (_, raw) in enumerate(chosen):
            path = out / str(i % 4) / f"{i:05}.eml"  # four folders, uploaded in parallel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)


if __name__ == "__main__":
    main()
