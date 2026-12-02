"""Declarative schema of the six Notion bases and value encoding helpers.

The schema is the single source of truth: setup_notion.py builds the bases
from it, and the app encodes page values with the *live* property types read
from Notion (so a title property is always sent as "title", never as
"rich_text", which is the bug in the course starter code).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from veille.security import safe_url

RICH_TEXT_CHUNK = 2000  # Notion limit per rich_text object

# Shared vocabularies --------------------------------------------------------

VALIDATION_STATUSES = ("À valider", "Validée", "Corrigée", "Rejetée")
SEVERITIES = ("Critique", "Haute", "Moyenne", "Basse")
TEXT_TYPES = ("CVE", "Cyberattaque", "Loi-Avis")
TEXT_SOURCES = ("NVD", "CISA KEV", "CERT-FR", "CNIL", "EUR-Lex", "Autre")
PROPOSERS = ("Agent", "Humain")

# Closed control catalogue: the LLM drafter may only pick from this list.
CONTROL_CATEGORIES = (
    "Chiffrement",
    "IAM",
    "MFA",
    "DLP",
    "Sauvegardes",
    "Gestion des correctifs",
    "Journalisation et détection",
    "Segmentation réseau",
    "Gestion des tiers",
    "Gestion des vulnérabilités",
    "Gouvernance et conformité",
)
CONTROL_TYPES = ("Technique", "Organisationnel")
IMPACTS = ("Critique", "Élevé", "Modéré", "Faible")
LIKELIHOODS = ("Élevée", "Moyenne", "Faible")
DATA_CATEGORIES = (
    "Données personnelles",
    "Données sensibles (art. 9)",
    "Données de santé",
    "Données financières",
    "Identifiants et secrets",
    "Propriété intellectuelle",
)
AUTHORITIES = ("CNIL", "CJUE", "Conseil d'État", "Autre APD")
LOT_STATUSES = ("À faire", "En cours", "Terminé", "Bloqué")

_COLORS = ("red", "orange", "yellow", "green", "blue", "purple", "pink", "brown", "gray")
_FIXED_COLORS = {
    "Critique": "red",
    "Haute": "orange",
    "Élevé": "orange",
    "Élevée": "orange",
    "Moyenne": "yellow",
    "Modéré": "yellow",
    "Basse": "green",
    "Faible": "green",
    "À valider": "yellow",
    "Validée": "green",
    "Corrigée": "blue",
    "Rejetée": "red",
    "Terminé": "green",
    "Bloqué": "red",
    "En cours": "blue",
    "Agent": "purple",
    "Humain": "blue",
}


@dataclass(frozen=True)
class Prop:
    name: str
    type: str
    options: tuple[str, ...] = ()
    number_format: str = "number"

    def config(self) -> dict[str, Any]:
        """Property configuration payload for create database / update data source."""
        if self.type in ("select", "multi_select"):
            opts = [
                {"name": o, "color": _FIXED_COLORS.get(o, _COLORS[i % len(_COLORS)])}
                for i, o in enumerate(self.options)
            ]
            return {self.type: {"options": opts}}
        if self.type == "number":
            return {"number": {"format": self.number_format}}
        return {self.type: {}}


@dataclass(frozen=True)
class Base:
    key: str
    title: str
    props: tuple[Prop, ...]
    description: str = ""
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def title_prop(self) -> str:
        return next(p.name for p in self.props if p.type == "title")

    def types(self) -> dict[str, str]:
        """Property name -> Notion type, relations included."""
        result = {p.name: p.type for p in self.props}
        for rel in relations_of(self.key):
            result[rel.prop_on(self.key)] = "relation"
        return result

    def properties_config(self) -> dict[str, Any]:
        return {p.name: p.config() for p in self.props}


EXTERNAL_ID = Prop("ID externe", "rich_text")

BASES: tuple[Base, ...] = (
    Base(
        key="textes",
        title="Textes",
        description="CVE, cyberattaques, lois et avis collectés par l'agent de veille",
        props=(
            Prop("Titre", "title"),
            EXTERNAL_ID,
            Prop("Type", "select", TEXT_TYPES),
            Prop("Source", "select", TEXT_SOURCES),
            Prop("Gravité", "select", SEVERITIES),
            Prop("CVSS", "number"),
            Prop("EPSS", "number", number_format="percent"),
            Prop("KEV", "checkbox"),
            Prop("Date", "date"),
            Prop("Lien", "url"),
            Prop("Résumé", "rich_text"),
        ),
    ),
    Base(
        key="exigences",
        title="Exigences",
        description="Exigences de sécurité des données, soumises à validation humaine",
        props=(
            Prop("Libellé", "title"),
            EXTERNAL_ID,
            Prop("Statut validation", "select", VALIDATION_STATUSES),
            Prop("Commentaire relecteur", "rich_text"),
            Prop("Proposé par", "select", PROPOSERS),
            Prop("Justification agent", "rich_text"),
            Prop("Décidé par", "rich_text"),
            Prop("Décidé le", "date"),
        ),
    ),
    Base(
        key="controles",
        title="Contrôles",
        description="Mesures de sécurité issues d'un catalogue fermé",
        props=(
            Prop("Nom", "title"),
            EXTERNAL_ID,
            Prop("Catégorie", "select", CONTROL_CATEGORIES),
            Prop("Type", "select", CONTROL_TYPES),
            Prop("Référentiel", "rich_text"),
        ),
    ),
    Base(
        key="risques",
        title="Risques",
        description="Scénarios de risque sur les données",
        props=(
            Prop("Scénario", "title"),
            EXTERNAL_ID,
            Prop("Impact", "select", IMPACTS),
            Prop("Probabilité", "select", LIKELIHOODS),
            Prop("Données concernées", "multi_select", DATA_CATEGORIES),
        ),
    ),
    Base(
        key="jurisprudence",
        title="Jurisprudence",
        description="Décisions et sanctions liées à la sécurité des données",
        props=(
            Prop("Décision", "title"),
            EXTERNAL_ID,
            Prop("Autorité", "select", AUTHORITIES),
            Prop("Montant", "number", number_format="euro"),
            Prop("Date", "date"),
            Prop("Lien", "url"),
        ),
    ),
    Base(
        key="lots",
        title="Lots d'action",
        description="Plans d'action avec responsable, échéance et avancement",
        props=(
            Prop("Nom", "title"),
            EXTERNAL_ID,
            Prop("Responsable", "rich_text"),
            Prop("Échéance", "date"),
            Prop("Avancement", "number", number_format="percent"),
            Prop("Statut", "select", LOT_STATUSES),
        ),
    ),
)

BASES_BY_KEY: dict[str, Base] = {b.key: b for b in BASES}


@dataclass(frozen=True)
class Relation:
    """A two-way (dual) relation between bases a and b."""

    a: str
    b: str

    def prop_on(self, key: str) -> str:
        """Name of the relation property on base `key` (named after the other base)."""
        if key == self.a:
            return BASES_BY_KEY[self.b].title
        if key == self.b:
            return BASES_BY_KEY[self.a].title
        raise KeyError(key)

    def other(self, key: str) -> str:
        return self.b if key == self.a else self.a


# One entry per pair: dual relations create the reverse property automatically.
RELATIONS: tuple[Relation, ...] = (
    Relation("textes", "exigences"),
    Relation("textes", "risques"),
    Relation("textes", "jurisprudence"),
    Relation("exigences", "controles"),
    Relation("exigences", "lots"),
    Relation("controles", "risques"),
    Relation("risques", "jurisprudence"),
)


def relations_of(key: str) -> list[Relation]:
    return [r for r in RELATIONS if key in (r.a, r.b)]


# Value encoding -------------------------------------------------------------


def _rich_text(value: str) -> list[dict[str, Any]]:
    text = str(value)
    if not text:
        return []
    return [
        {"type": "text", "text": {"content": text[i : i + RICH_TEXT_CHUNK]}}
        for i in range(0, len(text), RICH_TEXT_CHUNK)
    ]


def _iso(value: Any) -> str:
    if isinstance(value, datetime | date):
        return value.isoformat()
    return str(value)


def encode_value(ptype: str, value: Any) -> dict[str, Any]:
    """Encode a Python value as a Notion page property value of type `ptype`."""
    if ptype == "title":
        return {"title": _rich_text(value or "")}
    if ptype == "rich_text":
        return {"rich_text": _rich_text(value or "")}
    if ptype == "select":
        return {"select": {"name": value} if value else None}
    if ptype == "multi_select":
        return {"multi_select": [{"name": v} for v in (value or [])]}
    if ptype == "number":
        return {"number": None if value is None else float(value)}
    if ptype == "checkbox":
        return {"checkbox": bool(value)}
    if ptype == "date":
        return {"date": {"start": _iso(value)} if value else None}
    if ptype == "url":
        # Only http(s) links reach Notion: feeds are untrusted (javascript:, data: ...).
        return {"url": safe_url(value)}
    if ptype == "relation":
        return {"relation": [{"id": pid} for pid in (value or [])]}
    if ptype == "people":
        return {"people": [{"id": uid} for uid in (value or [])]}
    raise ValueError(f"Unsupported Notion property type: {ptype}")


def build_properties(types: Mapping[str, str], values: Mapping[str, Any]) -> dict[str, Any]:
    """Encode `values` using the property types in `types`.

    `types` should come from the live data source (live_types()) whenever
    possible. Unknown property names raise instead of being silently dropped.
    """
    unknown = [name for name in values if name not in types]
    if unknown:
        raise KeyError(f"Unknown Notion properties: {unknown}")
    return {name: encode_value(types[name], v) for name, v in values.items()}


def live_types(data_source: Mapping[str, Any]) -> dict[str, str]:
    """Property name -> type from a retrieved data source object."""
    return {name: p["type"] for name, p in data_source.get("properties", {}).items()}


def _plain(rich: Iterable[Mapping[str, Any]]) -> str:
    return "".join(r.get("plain_text") or r.get("text", {}).get("content", "") for r in rich)


def decode_value(prop: Mapping[str, Any]) -> Any:
    """Decode a page property value into a plain Python value."""
    ptype = prop.get("type")
    raw = prop.get(ptype) if ptype else None
    if ptype in ("title", "rich_text"):
        return _plain(raw or [])
    if ptype == "select":
        return raw.get("name") if raw else None
    if ptype == "multi_select":
        return [o["name"] for o in raw or []]
    if ptype == "date":
        return raw.get("start") if raw else None
    if ptype == "relation":
        return [r["id"] for r in raw or []]
    if ptype == "people":
        return [p.get("name") or p.get("id") for p in raw or []]
    return raw


def decode_page(page: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten a Notion page into {property: value} plus page metadata."""
    record = {name: decode_value(p) for name, p in page.get("properties", {}).items()}
    record["_id"] = page.get("id")
    record["_last_edited_time"] = page.get("last_edited_time")
    record["_url"] = page.get("url")
    return record
