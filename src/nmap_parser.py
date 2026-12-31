"""Parse an Nmap XML export into a normalized surface CSV.

Usage:
    python src/nmap_parser.py --xml evidence/T0/nmap_tcp.xml --out results/surface_before.csv

Columns produced by the parser are factual Nmap observations. The analyst
annotation columns (besoin_fonctionnel, exposition_requise, risque, preuve)
are merged from --annotations when provided; otherwise they stay empty and
must be filled by hand from evidence/T0 and evidence/T1.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

from lxml import etree

FIELDS = [
    "port", "protocole", "etat", "service", "version",
    "interface", "processus", "besoin_fonctionnel",
    "exposition_requise", "risque", "preuve",
]


def parse_nmap(xml_path: Path) -> list[dict[str, str]]:
    """Extract host ports, states, service names and versions from Nmap XML."""
    root = etree.parse(str(xml_path)).getroot()
    rows: list[dict[str, str]] = []
    for host in root.findall("host"):
        for ports in host.findall("ports"):
            for port in ports.findall("port"):
                state_el = port.find("state")
                service_el = port.find("service")
                state = state_el.get("state", "") if state_el is not None else ""
                if state != "open":
                    continue
                rows.append({
                    "port": port.get("portid", ""),
                    "protocole": port.get("protocol", ""),
                    "etat": state,
                    "service": service_el.get("name", "") if service_el is not None else "",
                    "version": (
                        " ".join(
                            v for v in [
                                service_el.get("product", ""),
                                service_el.get("version", ""),
                            ] if v
                        )
                        if service_el is not None else ""
                    ),
                    "interface": "",       # filled from ss -tulpen during analysis
                    "processus": "",       # filled from ss -tulpen during analysis
                    "besoin_fonctionnel": "",
                    "exposition_requise": "",
                    "risque": "",
                    "preuve": str(xml_path),
                })
    return sorted(rows, key=lambda r: (int(r["port"] or 0), r["protocole"]))


def merge_annotations(rows: list[dict[str, str]], ann_path: Path) -> list[dict[str, str]]:
    """Join analyst annotations keyed by (port, protocole)."""
    with ann_path.open(encoding="utf-8", newline="") as fh:
        ann = {(r["port"].strip(), r["protocole"].strip()): r
               for r in csv.DictReader(fh, delimiter=";")}
    for row in rows:
        extra = ann.get((row["port"], row["protocole"]), {})
        for key in ("interface", "processus", "besoin_fonctionnel",
                    "exposition_requise", "risque", "preuve"):
            if extra.get(key):
                row[key] = extra[key]
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xml", type=Path, required=True)
    ap.add_argument("--annotations", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rows = parse_nmap(args.xml)
    if args.annotations:
        rows = merge_annotations(rows, args.annotations)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[nmap_parser] {len(rows)} open port(s) -> {args.out}")


if __name__ == "__main__":
    main()
