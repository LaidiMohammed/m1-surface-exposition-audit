"""Local Streamlit dashboard for the P7 exposure-surface audit (reads results/*.csv only)."""
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"


def read_csv(name: str) -> pd.DataFrame:
    path = RES / name
    return pd.read_csv(path, sep=";") if path.exists() else pd.DataFrame()


def main() -> None:
    st.set_page_config(page_title="P7 — Surface d'exposition", layout="wide")
    st.title("Projet 7 — Audit de la surface d'exposition et durcissement")
    st.caption("Données locales issues de evidence/T0 et evidence/T1 · aucune requête réseau")

    before, after = read_csv("surface_before.csv"), read_csv("surface_after.csv")
    mesures, comparaison = read_csv("mesures_durcissement.csv"), read_csv("comparaison.csv")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Ports ouverts T0", len(before))
    c2.metric("Ports ouverts T1", len(after))
    c3.metric("Mesures vérifiées", int((mesures["verifie"] == "oui").sum()) if "verifie" in mesures else 0)
    c4.metric("Mesures non appliquées", int((mesures["verifie"] == "non").sum()) if "verifie" in mesures else 0)

    st.subheader("Surface avant / après")
    st.dataframe(comparaison, use_container_width=True)

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("T0 — état initial")
        st.dataframe(before, use_container_width=True)
    with col2:
        st.subheader("T1 — après durcissement")
        st.dataframe(after, use_container_width=True)

    if not before.empty and not after.empty:
        fig = px.bar(
            x=["T0", "T1"],
            y=[len(before), len(after)],
            labels={"x": "Campagne", "y": "Ports TCP ouverts (Nmap)"},
            title="Réduction de la surface TCP exposée",
        )
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Mesures de durcissement")
    st.dataframe(mesures, use_container_width=True)

    st.subheader("Limites")
    st.markdown(
        "- `/proc/sys` en lecture seule dans le conteneur : M6 (sysctl) non appliquée.\n"
        "- `CAP_AUDIT_CONTROL` absent : M7 (auditd) non appliquée (documenté comme échec).\n"
        "- `p7-juice` (3000/tcp) reste exposé sur le réseau interne `p7lab`, jamais publié sur l'hôte ; "
        "ses vulnérabilités applicatives sont hors périmètre du Projet 7.\n"
        "- `filtered` dans Nmap signale un filtrage UFW, pas l'arrêt du service (6379 écoute sur loopback).\n"
        "- Laboratoire conteneurisé, non représentatif d'une production ; comparaison à paramètres Nmap identiques."
    )


if __name__ == "__main__":
    main()
