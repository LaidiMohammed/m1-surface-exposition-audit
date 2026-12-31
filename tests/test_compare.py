"""Unit tests for the before/after comparator (synthetic fixtures, not lab evidence)."""
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from compare_exports import compare, load  # noqa: E402

COLS = ["protocole", "port", "interface", "etat", "service", "version",
        "besoin_fonctionnel", "exposition_requise", "risque", "preuve"]


def row(port, interface="0.0.0.0", **kw):
    r = {c: "" for c in COLS}
    r.update({"protocole": "tcp", "port": str(port), "interface": interface,
              "etat": "open", "service": "http", "version": "nginx"})
    r.update(kw)
    return r


class CompareTest(unittest.TestCase):
    def test_removed_added_changed_unchanged(self):
        before = pd.DataFrame([
            row(8080, service="http", version="SimpleHTTPServer"),  # removed
            row(22, service="ssh", version="OpenSSH 9.6p1"),       # unchanged
            row(80, service="http", version="nginx 1.24.0"),       # version changed
            row(6379, interface="0.0.0.0", service="redis", version="7.0.15"),  # interface changed
        ])
        after = pd.DataFrame([
            row(22, service="ssh", version="OpenSSH 9.6p1"),
            row(80, service="http", version="nginx"),
            row(6379, interface="127.0.0.1", service="redis", version="7.0.15"),
            row(9000, service="monitor"),                          # added
        ])
        out = compare(before, after).set_index(["port", "interface"])
        self.assertEqual(out.loc[("8080", "0.0.0.0"), "statut"], "supprimé")
        self.assertEqual(out.loc[("9000", "0.0.0.0"), "statut"], "ajouté")
        self.assertEqual(out.loc[("22", "0.0.0.0"), "statut"], "inchangé")
        self.assertIn("version", out.loc[("80", "0.0.0.0"), "statut"])
        self.assertEqual(
            len(out.loc[[("6379", "0.0.0.0"), ("6379", "127.0.0.1")]]), 2
        )

    def test_load_deduplicates_and_trims(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "surface.csv"
            p.write_text(
                ",".join(COLS) + "\n"
                + ",".join(["tcp", " 80 ", "0.0.0.0", "open", "nginx", "", "", "", "", ""]) + "\n"
                + ",".join(["tcp", "80", "0.0.0.0", "open", "nginx", "", "", "", "", ""]) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(len(load(p)), 1)


if __name__ == "__main__":
    unittest.main()
