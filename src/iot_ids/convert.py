"""Convert a dataset CSV into canonical JSON Lines (offline, no Kafka).

Used to build the bootstrap training set from the deterministic 30 % split
(see adapters.is_bootstrap_row), so the first model exists before streaming starts.
"""

import argparse
import json
import os

from .adapters import is_bootstrap_row, iter_events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--dataset", default="auto")
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=300_000)
    a = ap.parse_args()

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    n = 0
    with open(a.out, "w") as fh:
        for idx, _raw, ev in iter_events(a.file, a.dataset):
            if not is_bootstrap_row(idx):
                continue
            fh.write(json.dumps(ev) + "\n")
            n += 1
            if n >= a.limit:
                break
    print(f"bootstrap set: {n} events -> {a.out}")


if __name__ == "__main__":
    main()
