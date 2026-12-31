"""Compare two normalized exposure-surface exports (before / after hardening).

Keys are (protocole, port, interface): an IPv4 and an IPv6 listener on the same
port are distinct rows and must not be merged. State, service and version
changes are reported in addition to additions/removals.

Usage:
    python src/compare_exports.py --before results/surface_before.csv \
        --after results/surface_after.csv --out results/comparaison.csv
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

KEYS = ["protocole", "port", "interface"]
WATCH = ["etat", "service", "version", "exposition_requise", "risque"]


def load(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, dtype=str).fillna("")
    for col in KEYS:
        if col in df.columns:
            df[col] = df[col].str.strip()
    return df.drop_duplicates(subset=[c for c in KEYS if c in df.columns])


def compare(before: pd.DataFrame, after: pd.DataFrame) -> pd.DataFrame:
    a = before.copy()
    b = after.copy()
    for col in WATCH:
        if col not in a.columns:
            a[col] = ""
        if col not in b.columns:
            b[col] = ""
    merged = a.merge(b, on=KEYS, how="outer", suffixes=("_avant", "_apres"), indicator=True)
    status = merged["_merge"].map({
        "left_only": "supprimé",
        "right_only": "ajouté",
        "both": "inchangé",
    })
    changes = []
    for _, row in merged.iterrows():
        if row["_merge"] != "both":
            changes.append(status.loc[_])
            continue
        diffs = [c for c in WATCH if str(row[f"{c}_avant"]) != str(row[f"{c}_apres"])]
        changes.append("modifié (" + ", ".join(diffs) + ")" if diffs else "inchangé")
    merged["statut"] = changes
    return merged.drop(columns="_merge")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--before", type=Path, required=True)
    ap.add_argument("--after", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    df = compare(load(args.before), load(args.after))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out, index=False)
    print(f"[compare_exports] {len(df)} row(s) -> {args.out}")


if __name__ == "__main__":
    main()
