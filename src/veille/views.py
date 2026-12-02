"""Read models shared by the Streamlit app, the report and the CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any

from veille.store import Record, Store

GRAVITE_ORDER = {"Critique": 0, "Haute": 1, "Moyenne": 2, "Basse": 3}


@dataclass
class Gaps:
    textes_sans_exigence: list[Record] = field(default_factory=list)
    exigences_sans_controle: list[Record] = field(default_factory=list)
    risques_sans_controle: list[Record] = field(default_factory=list)
    validees_sans_lot: list[Record] = field(default_factory=list)

    @property
    def total(self) -> int:
        return (
            len(self.textes_sans_exigence)
            + len(self.exigences_sans_controle)
            + len(self.risques_sans_controle)
            + len(self.validees_sans_lot)
        )


def sorted_textes(store: Store) -> list[Record]:
    return sorted(
        store.records("textes"),
        key=lambda r: (
            GRAVITE_ORDER.get(str(r.props.get("Gravité")), 9),
            str(r.props.get("Date") or ""),
        ),
        reverse=False,
    )


def gaps(store: Store) -> Gaps:
    g = Gaps()
    for t in store.records("textes"):
        if t.props.get("Gravité") in ("Critique", "Haute") and not store.related("textes", t.key, "exigences"):
            g.textes_sans_exigence.append(t)
    for e in store.records("exigences"):
        if e.props.get("Statut validation") == "Rejetée":
            continue
        if not store.related("exigences", e.key, "controles"):
            g.exigences_sans_controle.append(e)
        if e.props.get("Statut validation") in ("Validée", "Corrigée") and not store.related(
            "exigences", e.key, "lots"
        ):
            g.validees_sans_lot.append(e)
    for r in store.records("risques"):
        if not store.related("risques", r.key, "controles"):
            g.risques_sans_controle.append(r)
    return g


def lot_rows(store: Store, today: date | None = None) -> list[dict[str, Any]]:
    today = today or date.today()
    rows = []
    for lot in store.records("lots"):
        p = lot.props
        due = p.get("Échéance")
        progress = float(p.get("Avancement") or 0)
        days = (date.fromisoformat(str(due)[:10]) - today).days if due else None
        late = days is not None and days < 0 and progress < 1
        rows.append(
            {
                "key": lot.key,
                "Nom": p.get("Nom"),
                "Responsable": p.get("Responsable"),
                "Échéance": due,
                "Jours restants": days,
                "Avancement": progress,
                "Statut": p.get("Statut"),
                "En retard": late,
                "Exigences": ", ".join(e.key for e in store.related("lots", lot.key, "exigences")),
            }
        )
    return sorted(
        rows,
        key=lambda r: (
            not r["En retard"],
            r["Jours restants"] if r["Jours restants"] is not None else 9999,
        ),
    )


def kpis(store: Store) -> dict[str, Any]:
    exigences = store.records("exigences")
    statuses = [e.props.get("Statut validation") for e in exigences]
    decided = sum(s in ("Validée", "Corrigée", "Rejetée") for s in statuses)
    textes = store.records("textes")
    lots = lot_rows(store)
    return {
        "textes": len(textes),
        "critiques": sum(t.props.get("Gravité") == "Critique" for t in textes),
        "kev": sum(bool(t.props.get("KEV")) for t in textes),
        "exigences": len(exigences),
        "a_valider": statuses.count("À valider"),
        "taux_decision": decided / len(exigences) if exigences else 0.0,
        "lots": len(lots),
        "lots_en_retard": sum(r["En retard"] for r in lots),
        "avancement_moyen": sum(r["Avancement"] for r in lots) / len(lots) if lots else 0.0,
    }


def matrix_dot(store: Store, *, only_keys: set[str] | None = None) -> str:
    """Graphviz DOT of the Textes -> Exigences -> Contrôles -> Risques -> Jurisprudence
    chain, plus Lots. Coverage gaps are drawn in red."""
    g = gaps(store)
    red = {r.key for r in g.textes_sans_exigence + g.exigences_sans_controle + g.risques_sans_controle}
    red |= {r.key for r in g.validees_sans_lot}
    colors = {
        "textes": "#dbeafe",
        "exigences": "#fef9c3",
        "controles": "#dcfce7",
        "risques": "#fee2e2",
        "jurisprudence": "#ede9fe",
        "lots": "#e0f2fe",
    }
    lines = [
        "digraph G {",
        "rankdir=LR; nodesep=0.15; ranksep=0.6;",
        'node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=9];',
    ]

    def keep(key: str) -> bool:
        return only_keys is None or key in only_keys

    def label(rec: Record) -> str:
        title = rec.title.replace('"', "'")
        return f"{rec.key}\\n{title[:38]}{'…' if len(title) > 38 else ''}"

    for base, fill in colors.items():
        for rec in store.records(base):
            if not keep(rec.key):
                continue
            border = ', color="#dc2626", penwidth=2' if rec.key in red else ""
            status = rec.props.get("Statut validation")
            if status == "Rejetée":
                border += ', fontcolor="#9ca3af", style="rounded,filled,dashed"'
            lines.append(f'"{base}:{rec.key}" [label="{label(rec)}", fillcolor="{fill}"{border}];')
    edges = (
        ("textes", "exigences"),
        ("exigences", "controles"),
        ("controles", "risques"),
        ("risques", "jurisprudence"),
        ("exigences", "lots"),
        ("textes", "risques"),
        ("textes", "jurisprudence"),
    )
    for a, b in edges:
        style = (
            ' [style=dashed, color="#9ca3af"]' if (a, b) in (("textes", "risques"), ("textes", "jurisprudence")) else ""
        )
        for rec in store.records(a):
            if not keep(rec.key):
                continue
            for k in rec.rels.get(b, []):
                if keep(k):
                    lines.append(f'"{a}:{rec.key}" -> "{b}:{k}"{style};')
    lines.append("}")
    return "\n".join(lines)


def neighbourhood(store: Store, text_key: str) -> set[str]:
    """Keys reachable from a text (for a focused matrix)."""
    keys = {text_key}
    ex = store.related("textes", text_key, "exigences")
    keys |= {e.key for e in ex}
    for e in ex:
        ctrls = store.related("exigences", e.key, "controles")
        keys |= {c.key for c in ctrls}
        keys |= {lot.key for lot in store.related("exigences", e.key, "lots")}
    risks = store.related("textes", text_key, "risques")
    keys |= {r.key for r in risks}
    for r in risks:
        keys |= {j.key for j in store.related("risques", r.key, "jurisprudence")}
    keys |= {j.key for j in store.related("textes", text_key, "jurisprudence")}
    return keys
