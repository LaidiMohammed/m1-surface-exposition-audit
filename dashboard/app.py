"""Local Streamlit dashboard for the P7 exposure-surface audit.

Reads ONLY CSV files from results/ and docs/ (no network calls, no hardcoded metrics).
"""
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent


def read_csv(rel: str, sep: str = ";") -> pd.DataFrame:
    path = ROOT / rel
    return pd.read_csv(path, sep=sep, dtype=str).fillna("") if path.exists() else pd.DataFrame()


def main() -> None:
    st.set_page_config(page_title="P7 — Surface d'exposition", layout="wide")
    st.title("Projet 7 — Audit de la surface d'exposition et durcissement")
    st.caption("Données locales issues de evidence/ et results/ · aucun appel réseau")

    before = read_csv("results/surface_before.csv", ",")
    after = read_csv("results/surface_after.csv", ",")
    comp = read_csv("results/comparaison.csv", ",")
    mesures = read_csv("results/mesures_durcissement.csv")
    cve = read_csv("docs/cve_table.csv")
    parameters = (ROOT / "evidence/T1/parameters.txt").read_text(encoding="utf-8") \
        if (ROOT / "evidence/T1/parameters.txt").exists() else ""

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Ports ouverts T0", len(before))
    c2.metric("Ports ouverts T1", len(after))
    c3.metric("Mesures vérifiées", int((mesures["verifie"] == "oui").sum()) if "verifie" in mesures else 0)
    c4.metric("Mesures non appliquées", int((mesures["verifie"] == "non").sum()) if "verifie" in mesures else 0)

    tabs = st.tabs(["Surface", "CVE / CVSS", "ATT&CK", "Mesures", "Graphiques"])
    with tabs[0]:
        st.subheader("Comparaison avant / après")
        st.dataframe(comp, use_container_width=True)
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("T0 — état initial")
            st.dataframe(before, use_container_width=True)
        with col2:
            st.subheader("T1 — après durcissement")
            st.dataframe(after, use_container_width=True)
    with tabs[1]:
        st.subheader("CVE par version et applicabilité (NVD, 31/12/2026)")
        st.dataframe(cve, use_container_width=True)
        st.caption("Aucune exploitation : seule la vérification de version et de configuration est réalisée.")
    with tabs[2]:
        st.subheader("Cartographie ATT&CK — lecture défensive")
        st.markdown((ROOT / "docs/attack_mapping.md").read_text(encoding="utf-8"))
    with tabs[3]:
        st.subheader("Mesures M1 à M12")
        st.dataframe(mesures, use_container_width=True)
    with tabs[4]:
        st.subheader("Évolution des ports ouverts")
        fig = px.bar(x=["T0", "T1"], y=[len(before), len(after)],
                     labels={"x": "Campagne", "y": "Ports TCP ouverts (Nmap)"},
                     title="Réduction de la surface TCP exposée")
        st.plotly_chart(fig, use_container_width=True)
        lynis = pd.read_csv(ROOT / "docs/lynis_index.csv", sep=";") if (ROOT / "docs/lynis_index.csv").exists() else pd.DataFrame()
        if not lynis.empty:
            st.subheader("Indice Lynis avant / après")
            st.plotly_chart(px.bar(lynis, x="campagne", y="hardening_index",
                                   title="hardening_index Lynis 3.0.9"), use_container_width=True)

    st.subheader("Limites")
    st.markdown(
        "- M6 (sysctl) et M7 (auditd) non appliqués : limites du conteneur non privilégié.\n"
        "- `filtered` dans Nmap signale un filtrage UFW, pas l'arrêt du service (6379 écoute sur loopback).\n"
        "- `p7-juice` (3000/tcp) reste sur le réseau interne `p7lab`, jamais publié sur l'hôte.\n"
        "- `--top-ports 10000` : les ports > 10 000 ne sont pas évalués ; biais `--top-ports 1000` documenté.\n"
        "- Laboratoire conteneurisé, non représentatif d'une production."
    )
    st.markdown("---")
    st.caption("Preuves : evidence/T0 et evidence/T1 · " + parameters.splitlines()[0]
               + " · aucun appel réseau")


if __name__ == "__main__":
    main()
