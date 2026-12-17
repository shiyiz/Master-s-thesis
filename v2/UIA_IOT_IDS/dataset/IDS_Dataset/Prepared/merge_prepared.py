#!/usr/bin/env python3
"""
merge_prepared.py — rebuild train.csv and test.csv from the GitHub parts.

GitHub rejects files over 100 MB, so the leakage-free split is stored as
train_part01.csv ... and test_part01.csv ... (every part has the header row).
The training scripts merge the parts automatically the first time they run
(prepared_loader.py); this script does the same by hand and checks the row
counts against parts.json.

    python merge_prepared.py            # in this folder
STANDARD LIBRARY ONLY.
"""
import os, glob, json

HERE = os.path.dirname(os.path.abspath(__file__))


def merge(stem):
    parts = sorted(glob.glob(os.path.join(HERE, f"{stem}_part*.csv")))
    if not parts:
        raise SystemExit(f"no {stem}_partNN.csv files in {HERE}")
    dst = os.path.join(HERE, f"{stem}.csv")
    rows = 0
    with open(dst, "w", encoding="utf-8", newline="") as out:
        for i, p in enumerate(parts):
            with open(p, encoding="utf-8", newline="") as f:
                header = f.readline()
                if i == 0:
                    out.write(header)
                for line in f:
                    out.write(line)
                    rows += 1
    print(f"{stem}.csv: {len(parts)} parts, {rows:,} rows")
    return rows


if __name__ == "__main__":
    n_tr, n_te = merge("train"), merge("test")
    info = os.path.join(HERE, "parts.json")
    if os.path.exists(info):
        with open(info, encoding="utf-8") as f:
            exp = json.load(f)
        ok = (n_tr == exp["train_rows"] and n_te == exp["test_rows"])
        print("row counts match parts.json" if ok else
              f"WARNING: expected train {exp['train_rows']:,} / test {exp['test_rows']:,}")
