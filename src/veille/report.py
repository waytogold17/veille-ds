"""Executive watch report (Markdown) for a steering committee."""

from __future__ import annotations

from datetime import date

from veille.security import md_escape as E
from veille.store import Store
from veille.views import gaps, kpis, lot_rows, sorted_textes


def _pct(x: float) -> str:
    return f"{x:.0%}"


def build_report(store: Store, today: date | None = None) -> str:
    today = today or date.today()
    k = kpis(store)
    g = gaps(store)
    ok, broken, n = store.verify_audit()
    out = [
        f"# Rapport de veille CVE & sécurité des données - {today.isoformat()}",
        "",
        "## Synthèse",
        "",
        f"- **{k['textes']}** textes suivis, dont **{k['critiques']}** critiques et "
        f"**{k['kev']}** vulnérabilités exploitées (CISA KEV).",
        f"- **{k['exigences']}** exigences, **{k['a_valider']}** en attente de validation, "
        f"taux de décision {_pct(k['taux_decision'])}.",
        f"- **{k['lots']}** lots d'action, **{k['lots_en_retard']}** en retard, "
        f"avancement moyen {_pct(k['avancement_moyen'])}.",
        f"- Trous de couverture : **{g.total}**.",
        f"- Journal d'audit : {n} entrées, intégrité "
        + ("**vérifiée**." if ok else f"**ROMPUE à l'entrée {broken}**."),
        "",
        "## Menaces prioritaires",
        "",
        "| Gravité | Texte | CVSS | EPSS | KEV | Exigences |",
        "|---|---|---|---|---|---|",
    ]
    for t in sorted_textes(store)[:15]:
        p = t.props
        epss = f"{float(p['EPSS']):.0%}" if p.get("EPSS") is not None else "-"
        ex = len(store.related("textes", t.key, "exigences"))
        out.append(
            f"| {E(p.get('Gravité', '-'))} | {E(t.title)} | {E(p.get('CVSS') or '-')} | "
            f"{epss} | {'oui' if p.get('KEV') else 'non'} | {ex} |"
        )
    out += [
        "",
        "## Lots d'action",
        "",
        "| Lot | Responsable | Échéance | Avancement | État |",
        "|---|---|---|---|---|",
    ]
    for r in lot_rows(store, today):
        etat = "EN RETARD" if r["En retard"] else (r["Statut"] or "-")
        out.append(
            f"| {E(r['Nom'])} | {E(r['Responsable'] or '-')} | {E(r['Échéance'] or '-')} | "
            f"{_pct(r['Avancement'])} | {E(etat)} |"
        )
    out += ["", "## Trous de couverture", ""]
    sections = (
        ("Textes prioritaires sans exigence", g.textes_sans_exigence),
        ("Exigences sans contrôle", g.exigences_sans_controle),
        ("Risques sans contrôle", g.risques_sans_controle),
        ("Exigences validées sans lot d'action", g.validees_sans_lot),
    )
    for label, items in sections:
        out.append(f"- {label} : {len(items)}" + (" - " + ", ".join(E(i.key) for i in items[:10]) if items else ""))
    out += ["", "## Dernières décisions humaines", ""]
    decisions = [e for e in store.audit_entries(limit=200) if e.action.startswith("decision:")][:10]
    if not decisions:
        out.append("Aucune décision enregistrée.")
    for e in decisions:
        after = e.after or {}
        out.append(
            f"- {e.ts[:16].replace('T', ' ')} - **{E(e.actor)}** - {E(e.key)} -> "
            f"{E(after.get('Statut validation'))}"
            + (f" (« {E(after.get('Commentaire relecteur'))} »)" if after.get("Commentaire relecteur") else "")
        )
    out += [
        "",
        "---",
        "Généré par veille-ds. Les propositions de l'agent sont soumises à validation humaine ; "
        "seules les exigences validées ou corrigées engagent l'organisation.",
        "",
    ]
    return "\n".join(out)
