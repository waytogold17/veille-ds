"""Streamlit cockpit: four views over the watch, with human validation.

Run: streamlit run app.py
"""

from __future__ import annotations

import os
from datetime import date

import pandas as pd
import streamlit as st

from veille.alerts import read_alerts
from veille.config import Settings
from veille.notion.client import NotionError
from veille.notion.schema import (
    BASES_BY_KEY,
    LOT_STATUSES,
    SEVERITIES,
    TEXT_TYPES,
    VALIDATION_STATUSES,
    decode_page,
)
from veille.pipeline import run_collect, run_draft
from veille.report import build_report
from veille.service import CORRIGER, REJETER, VALIDER, ActionResult, DecisionError, Veille
from veille.store import OUTBOX_CONFLICT, OUTBOX_DONE, OUTBOX_FAILED, OUTBOX_PENDING
from veille.views import gaps, kpis, lot_rows, matrix_dot, neighbourhood, sorted_textes

VIEWS = (
    "1. Fil de veille",
    "2. Textes et matrices",
    "3. Validation humaine",
    "4. Pilotage et échéances",
)
SYNC_LABEL = {
    OUTBOX_DONE: "Synchronisé",
    OUTBOX_PENDING: "En attente",
    OUTBOX_FAILED: "Échec",
    OUTBOX_CONFLICT: "Conflit",
    "offline": "Hors-ligne (en file)",
}


@st.cache_resource(show_spinner=False)
def get_veille(state_dir: str) -> Veille:
    settings = Settings.load()
    v = Veille(settings)
    v.bootstrap()
    return v


def flash(kind: str, message: str) -> None:
    st.session_state.setdefault("flash", []).append((kind, message))


def show_flash() -> None:
    for kind, message in st.session_state.pop("flash", []):
        getattr(st, kind)(message)


def actor() -> str:
    return str(st.session_state.get("actor", "")).strip()


# -- sidebar ---------------------------------------------------------------------


def sidebar(v: Veille) -> str:
    st.sidebar.title("Veille CVE & Data Security")
    status = v.status()
    if status["mode"] == "Notion":
        st.sidebar.success("Notion connecté (API 2025-09-03)")
    else:
        st.sidebar.info("Mode hors-ligne : store local, file de synchro conservée")
    view = st.sidebar.radio("Vue", VIEWS, key="view")
    st.sidebar.text_input(
        "Relecteur (obligatoire pour décider)",
        key="actor",
        value=os.environ.get("VEILLE_REVIEWER", ""),
        help="Nom enregistré dans le journal d'audit et dans Notion (Décidé par).",
    )
    c1, c2, c3 = st.sidebar.columns(3)
    c1.metric("En attente", status["pending"])
    c2.metric("Conflits", status["conflicts"])
    c3.metric("Échecs", status["failed"])
    if status["audit_ok"]:
        st.sidebar.caption(f"Journal d'audit intègre ({status['audit_entries']} entrées chaînées)")
    else:
        st.sidebar.error(f"Journal d'audit ROMPU à l'entrée {status['audit_broken_at']}")
    if v.online:
        b1, b2 = st.sidebar.columns(2)
        if b1.button("Lire Notion", help="Notion -> store local", width="stretch"):
            try:
                flash("success", "Lecture Notion : " + v.pull().summary())
            except NotionError as exc:
                flash("error", f"Notion : {exc}")
            st.rerun()
        if b2.button("Pousser la file", help="store local -> Notion", width="stretch"):
            flash("info", "Synchro : " + v.push().summary())
            st.rerun()
    if status["last_error"]:
        st.sidebar.warning(status["last_error"][:300])
    return view


# -- view 1 ----------------------------------------------------------------------


def view_feed(v: Veille) -> None:
    st.header("Fil de veille")
    k = kpis(v.store)
    m = st.columns(5)
    m[0].metric("Textes suivis", k["textes"])
    m[1].metric("Critiques", k["critiques"])
    m[2].metric("Exploitées (KEV)", k["kev"])
    m[3].metric("Exigences à valider", k["a_valider"])
    m[4].metric("Lots en retard", k["lots_en_retard"])

    a1, a2, a3 = st.columns([1, 1, 2])
    if a1.button("Lancer la collecte", type="primary", help="NVD, CISA KEV, EPSS, CERT-FR"):
        with st.spinner("Collecte en cours..."):
            report = run_collect(v)
            sync = v.push()
        flash(
            "success",
            "Collecte : " + report.summary() + (f" | Synchro : {sync.summary()}" if v.online else ""),
        )
        st.rerun()
    if a2.button("Rédiger les propositions", help="Agent rédacteur : exigences, contrôles, risques à valider"):
        with st.spinner("Rédaction en cours..."):
            drafts = run_draft(v)
            sync = v.push()
        n = sum(len(d.exigences) for d in drafts)
        engines = ", ".join(sorted({d.engine for d in drafts})) or "aucun texte à traiter"
        flagged = [d.text_key for d in drafts if d.flags]
        msg = f"{n} exigences proposées sur {len(drafts)} textes ({engines})."
        if flagged:
            msg += f" Entrées suspectes neutralisées : {', '.join(flagged)}."
        flash("success", msg + (f" | Synchro : {sync.summary()}" if v.online else ""))
        st.rerun()
    last = v.store.get_meta("last_collect_report")
    if last:
        a3.caption(f"Dernière collecte : {last}")

    f1, f2, f3, f4 = st.columns([2, 2, 1, 2])
    gravites = f1.multiselect("Gravité", SEVERITIES, default=list(SEVERITIES), key="f_grav")
    types = f2.multiselect("Type", TEXT_TYPES, default=list(TEXT_TYPES), key="f_type")
    kev_only = f3.checkbox("KEV seulement", key="f_kev")
    query = f4.text_input("Recherche", key="f_q").strip().lower()

    rows = []
    for t in sorted_textes(v.store):
        p = t.props
        if p.get("Gravité") not in gravites or p.get("Type") not in types:
            continue
        if kev_only and not p.get("KEV"):
            continue
        if query and query not in f"{t.key} {t.title} {p.get('Résumé', '')}".lower():
            continue
        rows.append(
            {
                "Gravité": p.get("Gravité"),
                "Texte": t.title,
                "Type": p.get("Type"),
                "Source": p.get("Source"),
                "CVSS": p.get("CVSS"),
                "EPSS": (float(p["EPSS"]) * 100) if p.get("EPSS") is not None else None,
                "KEV": bool(p.get("KEV")),
                "Date": p.get("Date"),
                "Exigences": len(v.store.related("textes", t.key, "exigences")),
                "Lien": p.get("Lien"),
            }
        )
    st.caption(f"{len(rows)} textes affichés")
    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
        column_config={
            "EPSS": st.column_config.NumberColumn("EPSS", format="%.1f %%"),
            "Lien": st.column_config.LinkColumn("Lien", display_text="ouvrir"),
            "Texte": st.column_config.TextColumn("Texte", width="large"),
        },
    )
    alerts = read_alerts(v.settings.state_dir)
    with st.expander(f"Alertes émises ({len(alerts)})"):
        for line in alerts:
            st.text(line)
        if not alerts:
            st.caption("Aucune alerte : elles sont émises pour toute CVE exploitée (KEV) touchant l'inventaire.")


# -- view 2 ----------------------------------------------------------------------


def _records_table(records, columns: list[str]) -> None:
    if not records:
        st.caption("Aucun lien.")
        return
    st.dataframe(
        pd.DataFrame([{"ID": r.key, **{c: r.props.get(c) for c in columns}} for r in records]),
        hide_index=True,
        width="stretch",
    )


def view_matrix(v: Veille) -> None:
    st.header("Textes et matrices")
    textes = sorted_textes(v.store)
    if not textes:
        st.info("Aucun texte.")
        return
    labels = {t.key: f"[{t.props.get('Gravité')}] {t.title}" for t in textes}
    key = st.selectbox("Texte", list(labels), format_func=labels.get, key="m_text")
    t = v.store.get("textes", key)
    st.markdown(f"**{t.title}**")
    st.caption(
        " | ".join(
            str(x)
            for x in (
                t.props.get("Type"),
                t.props.get("Source"),
                t.props.get("Date"),
                t.props.get("Lien"),
            )
            if x
        )
    )
    if t.props.get("Résumé"):
        st.write(t.props["Résumé"])

    exigences = v.store.related("textes", key, "exigences")
    controles = {c.key: c for e in exigences for c in v.store.related("exigences", e.key, "controles")}
    risques = v.store.related("textes", key, "risques")
    juris = {j.key: j for j in v.store.related("textes", key, "jurisprudence")}
    for r in risques:
        juris.update({j.key: j for j in v.store.related("risques", r.key, "jurisprudence")})
    lots = {lot.key: lot for e in exigences for lot in v.store.related("exigences", e.key, "lots")}

    c1, c2 = st.columns(2)
    with c1:
        st.subheader(f"Exigences ({len(exigences)})")
        _records_table(exigences, ["Libellé", "Statut validation", "Proposé par"])
        st.subheader(f"Contrôles ({len(controles)})")
        _records_table(list(controles.values()), ["Nom", "Catégorie", "Référentiel"])
        st.subheader(f"Lots d'action ({len(lots)})")
        _records_table(list(lots.values()), ["Nom", "Responsable", "Échéance", "Avancement"])
    with c2:
        st.subheader(f"Risques ({len(risques)})")
        _records_table(risques, ["Scénario", "Impact", "Probabilité"])
        st.subheader(f"Jurisprudence ({len(juris)})")
        _records_table(list(juris.values()), ["Décision", "Autorité", "Montant"])

    st.subheader("Matrice de traçabilité")
    scope = st.radio("Périmètre", ("Texte sélectionné", "Vue globale"), horizontal=True, key="m_scope")
    only = neighbourhood(v.store, key) if scope == "Texte sélectionné" else None
    st.graphviz_chart(matrix_dot(v.store, only_keys=only), width="stretch")
    st.caption(
        "Bleu : textes, jaune : exigences, vert : contrôles, rouge clair : risques, "
        "violet : jurisprudence. Bordure rouge : trou de couverture. Pointillés : rejetée."
    )

    st.subheader("Vue croisée des 6 bases")
    cross = []
    for tx in textes:
        ex = v.store.related("textes", tx.key, "exigences")
        statuses = [e.props.get("Statut validation") for e in ex]
        ctrl = {c.key for e in ex for c in v.store.related("exigences", e.key, "controles")}
        lot = {lt.key for e in ex for lt in v.store.related("exigences", e.key, "lots")}
        rk = v.store.related("textes", tx.key, "risques")
        jr = {j.key for j in v.store.related("textes", tx.key, "jurisprudence")}
        jr |= {j.key for r in rk for j in v.store.related("risques", r.key, "jurisprudence")}
        cross.append(
            {
                "Texte": tx.key,
                "Gravité": tx.props.get("Gravité"),
                "Exigences": len(ex),
                "Validées": sum(s in ("Validée", "Corrigée") for s in statuses),
                "À valider": statuses.count("À valider"),
                "Contrôles": len(ctrl),
                "Risques": len(rk),
                "Jurisprudence": len(jr),
                "Lots": len(lot),
            }
        )
    st.dataframe(pd.DataFrame(cross), hide_index=True, width="stretch")

    st.subheader("Exigences x catégories de contrôles")
    pairs = [
        {"Exigence": e.key, "Catégorie": c.props.get("Catégorie")}
        for e in v.store.list("exigences")
        if e.props.get("Statut validation") != "Rejetée"
        for c in v.store.related("exigences", e.key, "controles")
    ]
    if pairs:
        df = pd.DataFrame(pairs)
        st.dataframe(pd.crosstab(df["Exigence"], df["Catégorie"]), width="stretch")

    g = gaps(v.store)
    st.subheader(f"Trous de couverture ({g.total})")
    for label, items in (
        ("Textes prioritaires sans exigence", g.textes_sans_exigence),
        ("Exigences sans contrôle", g.exigences_sans_controle),
        ("Risques sans contrôle", g.risques_sans_controle),
        ("Exigences validées sans lot d'action", g.validees_sans_lot),
    ):
        st.markdown(f"- **{label}** : {len(items)}" + (" - " + ", ".join(i.key for i in items) if items else ""))


# -- view 3 ----------------------------------------------------------------------


def _proof(v: Veille, key: str, result: ActionResult) -> None:
    """Show that the decision is persisted locally and, when synced, in Notion."""
    rec = v.store.get("exigences", key)
    local = {f: rec.props.get(f) for f in ("Libellé", "Statut validation", "Commentaire relecteur", "Décidé par")}
    lines = [
        f"Décision enregistrée : {key} -> {result.status} (audit n°{result.audit_seq}).",
        f"Store local : {local}",
        f"Notion : {SYNC_LABEL.get(result.sync, result.sync)}. {result.message}",
    ]
    if result.sync == OUTBOX_DONE and rec.page_id:
        try:
            page = decode_page(v.client.retrieve_page(rec.page_id))
            remote = {f: page.get(f) for f in local}
            lines.append(f"Relu dans Notion après PATCH /v1/pages/{rec.page_id} : {remote}")
        except NotionError as exc:
            lines.append(f"Relecture Notion impossible : {exc}")
    kind = "success" if result.sync in (OUTBOX_DONE, "offline") else "warning"
    flash(kind, "\n\n".join(lines))


def _decide(v: Veille, key: str, action: str, **kwargs) -> None:
    try:
        result = v.decide(key, action, actor=actor(), **kwargs)
    except DecisionError as exc:
        flash("error", str(exc))
    else:
        _proof(v, key, result)
    st.rerun()


def view_validation(v: Veille) -> None:
    st.header("Validation humaine")
    st.caption(
        "L'agent propose, l'humain décide. Chaque décision est enregistrée en local, "
        "chaînée dans le journal d'audit puis envoyée à Notion (PATCH /v1/pages/{page_id})."
    )
    if not actor():
        st.warning("Renseignez votre nom de relecteur dans la barre latérale avant de décider.")
    f1, f2 = st.columns(2)
    statuses = f1.multiselect("Statut", VALIDATION_STATUSES, default=["À valider"], key="v_status")
    proposers = f2.multiselect("Proposé par", ["Agent", "Humain"], default=["Agent", "Humain"], key="v_prop")
    items = [
        e
        for e in v.store.list("exigences")
        if e.props.get("Statut validation") in statuses and e.props.get("Proposé par", "Humain") in proposers
    ]
    st.caption(f"{len(items)} exigences")
    pending_keys = v.store.pending_keys()
    for e in items:
        p = e.props
        with st.container(border=True):
            top = st.columns([6, 2])
            top[0].markdown(f"**{p.get('Libellé')}**")
            sync_note = " - modification non synchronisée" if ("exigences", e.key) in pending_keys else ""
            top[1].caption(f"{e.key} | {p.get('Statut validation')} | {p.get('Proposé par', '-')}{sync_note}")
            textes = v.store.related("exigences", e.key, "textes")
            ctrls = v.store.related("exigences", e.key, "controles")
            if textes:
                st.caption("Textes : " + " ; ".join(t.title for t in textes))
            if ctrls:
                st.caption("Contrôles : " + " ; ".join(f"{c.props.get('Catégorie')} ({c.key})" for c in ctrls))
            if p.get("Justification agent"):
                st.caption("Justification de l'agent : " + str(p["Justification agent"]))
            if p.get("Commentaire relecteur"):
                st.caption(
                    f"Commentaire : {p['Commentaire relecteur']} (par {p.get('Décidé par')}, {p.get('Décidé le')})"
                )
            b = st.columns(3)
            if b[0].button("Valider", key=f"val_{e.key}", type="primary", width="stretch"):
                _decide(v, e.key, VALIDER)
            with b[1].popover("Corriger", width="stretch"):
                with st.form(f"cor_{e.key}"):
                    label = st.text_area("Nouveau libellé", value=str(p.get("Libellé") or ""))
                    comment = st.text_input("Commentaire (optionnel)")
                    if st.form_submit_button("Enregistrer la correction"):
                        _decide(v, e.key, CORRIGER, new_label=label, comment=comment)
            with b[2].popover("Rejeter", width="stretch"):
                with st.form(f"rej_{e.key}"):
                    comment = st.text_area("Motif du rejet (obligatoire)")
                    if st.form_submit_button("Confirmer le rejet"):
                        _decide(v, e.key, REJETER, comment=comment)

    st.divider()
    st.subheader("File de synchronisation Notion")
    queue = [i for i in v.store.outbox() if i.status != OUTBOX_DONE]
    if not queue:
        st.caption("Tout est synchronisé.")
    else:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "#": i.id,
                        "Base": BASES_BY_KEY[i.base].title,
                        "Clé": i.key,
                        "Opération": i.op,
                        "Statut": SYNC_LABEL.get(i.status, i.status),
                        "Essais": i.attempts,
                        "Prochain essai": i.next_attempt_at,
                        "Erreur": i.last_error,
                    }
                    for i in queue
                ]
            ),
            hide_index=True,
            width="stretch",
        )
        if v.online and v.store.outbox(OUTBOX_FAILED) and st.button("Relancer les échecs"):
            v.retry_failed()
            flash("info", "Synchro : " + v.push().summary())
            st.rerun()
        for item in v.store.outbox(OUTBOX_CONFLICT):
            with st.container(border=True):
                st.warning(f"Conflit sur {item.key} : {item.last_error}")
                c1, c2 = st.columns(2)
                if c1.button("Garder ma décision (écraser Notion)", key=f"cl_{item.id}"):
                    flash(
                        "info",
                        f"Conflit résolu : {v.resolve(item.id, 'local', actor() or 'inconnu')}",
                    )
                    st.rerun()
                if c2.button("Garder la version Notion", key=f"cn_{item.id}"):
                    flash(
                        "info",
                        f"Conflit résolu : {v.resolve(item.id, 'notion', actor() or 'inconnu')}",
                    )
                    st.rerun()

    st.subheader("Journal d'audit (chaîné SHA-256)")
    ok, broken, n = v.store.verify_audit()
    if ok:
        st.success(f"Intégrité vérifiée : {n} entrées, chaque entrée scelle la précédente.")
    else:
        st.error(f"Chaîne rompue à l'entrée {broken} : le journal a été modifié hors application.")
    entries = v.store.audit_entries(limit=50)
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "#": e.seq,
                    "Horodatage (UTC)": e.ts,
                    "Acteur": e.actor,
                    "Action": e.action,
                    "Clé": e.key,
                    "Avant": _short(e.before),
                    "Après": _short(e.after),
                    "Hash": e.hash[:12],
                }
                for e in entries
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    st.download_button(
        "Exporter le journal (JSONL)",
        v.store.export_audit_jsonl(),
        file_name="audit-veille.jsonl",
        mime="application/x-ndjson",
    )


def _short(value) -> str:
    if not value:
        return ""
    if isinstance(value, dict):
        keep = {
            k: val
            for k, val in value.items()
            if k in ("Statut validation", "Libellé", "Commentaire relecteur", "Avancement", "Statut")
        }
        value = keep or value
    text = str(value)
    return text if len(text) < 140 else text[:139] + "…"


# -- view 4 ----------------------------------------------------------------------


def view_pilotage(v: Veille) -> None:
    st.header("Pilotage et échéances")
    k = kpis(v.store)
    m = st.columns(4)
    m[0].metric("Lots d'action", k["lots"])
    m[1].metric("En retard", k["lots_en_retard"])
    m[2].metric("Avancement moyen", f"{k['avancement_moyen']:.0%}")
    m[3].metric("Exigences décidées", f"{k['taux_decision']:.0%}")

    rows = lot_rows(v.store)
    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(
            df.drop(columns=["key"]),
            hide_index=True,
            width="stretch",
            column_config={
                "Avancement": st.column_config.ProgressColumn("Avancement", min_value=0, max_value=1, format="percent"),
                "En retard": st.column_config.CheckboxColumn("En retard"),
                "Nom": st.column_config.TextColumn("Nom", width="large"),
            },
        )
        late = [r for r in rows if r["En retard"]]
        for r in late:
            st.error(
                f"En retard : {r['Nom']} ({r['Responsable']}), échéance {r['Échéance']}, "
                f"{-r['Jours restants']} jours de dépassement, avancement {r['Avancement']:.0%}."
            )
        chart = df[df["Jours restants"].notna()].set_index("Nom")[["Jours restants"]]
        if not chart.empty:
            st.caption("Jours restants avant échéance (négatif = dépassée)")
            st.bar_chart(chart)

        st.subheader("Mettre à jour un lot")
        with st.form("lot_update"):
            labels = {r["key"]: r["Nom"] for r in rows}
            key = st.selectbox("Lot", list(labels), format_func=labels.get)
            current = next(r for r in rows if r["key"] == key)
            progress = st.slider("Avancement (%)", 0, 100, round(current["Avancement"] * 100), step=5)
            statut = st.selectbox(
                "Statut",
                LOT_STATUSES,
                index=LOT_STATUSES.index(current["Statut"]) if current["Statut"] in LOT_STATUSES else 0,
            )
            if st.form_submit_button("Enregistrer"):
                try:
                    res = v.update_lot(key, actor=actor(), avancement=progress / 100, statut=statut)
                    flash("success", f"{key} mis à jour. {res.message}")
                except DecisionError as exc:
                    flash("error", str(exc))
                st.rerun()

    g = gaps(v.store)
    if g.validees_sans_lot:
        st.warning(
            "Exigences validées sans lot d'action : "
            + ", ".join(f"{e.key} ({e.props.get('Libellé')})" for e in g.validees_sans_lot)
        )

    st.subheader("Rapport de veille")
    report = build_report(v.store)
    st.download_button(
        "Télécharger le rapport (Markdown)",
        report,
        file_name=f"rapport-veille-{date.today().isoformat()}.md",
        mime="text/markdown",
    )
    with st.expander("Aperçu du rapport"):
        st.markdown(report)


# -- main ------------------------------------------------------------------------


def main() -> None:
    st.set_page_config(page_title="Veille CVE & Data Security", layout="wide")
    settings = Settings.load()
    v = get_veille(str(settings.state_dir))
    view = sidebar(v)
    show_flash()
    {
        VIEWS[0]: view_feed,
        VIEWS[1]: view_matrix,
        VIEWS[2]: view_validation,
        VIEWS[3]: view_pilotage,
    }[view](v)
