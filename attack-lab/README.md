# Attack lab

Attacks both ways the server can do the searching, naive and Mitra, with the real client, the real server and real emails. The default, searching on the device, sends the server no search to attack.

The victim uploads 5,000 sent Enron emails and searches 500 times. The server is honest but curious: it keeps its own data and a record of searches. An outside sender gets a few emails of their choice into the victim's inbox. Guesses are scored against the words the victim really typed.

| Attack | What the attacker needs |
|---|---|
| File injection, adaptive | Emails sent **after** the search. On the naive scheme nothing has to be searched again |
| File injection, non-adaptive | Emails sent **before** the search |
| Count | A plaintext copy of every email, which is a very strong assumption. On Mitra the server can't tell files apart, so it uses counts per upload |

Injection runs twice: once with the attacker knowing the victim's 3,000 most common words, as in the paper, and once guessing them from other people's mail.

## Run it
Needs the Rust toolchain and Python 3.11. Download [enron_mail_20150507.tar.gz](https://www.cs.cmu.edu/~enron/) (443 MB) into `data/enron/`.
```
cargo build --release
python attack-lab/prepare.py
python attack-lab/run.py
```
`run.py` takes about two minutes and writes `results.json`. The results are explained in [LEAKAGE.md](../docs/LEAKAGE.md). Everything in `data/` is ignored by git: these are real people's emails.

## Outside check
[LEAKER](https://github.com/encryptogroup/LEAKER) is a published framework of leakage attacks. It has no file-injection attack, so it can't check that one. `leaker_check.py` runs its unmodified Count attack on what our server saw under the naive scheme and compares every answer with ours.
```
git clone https://github.com/encryptogroup/LEAKER attack-lab/data/LEAKER
git -C attack-lab/data/LEAKER checkout 5ab05233524832b034626f674af519eb45e7c25c
pip install numpy scipy pandas numba networkx sympy more-itertools mpmath dill whoosh nltk mail-parser urlextract tika python-pptx matplotlib powerlaw sqlparse
python attack-lab/leaker_check.py
```
