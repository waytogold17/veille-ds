from __future__ import annotations

import pytest

from veille.notion.schema import (
    BASES,
    BASES_BY_KEY,
    RELATIONS,
    VALIDATION_STATUSES,
    build_properties,
    decode_value,
    encode_value,
)


def test_six_bases_with_one_title_each():
    assert [b.title for b in BASES] == [
        "Textes",
        "Exigences",
        "Contrôles",
        "Risques",
        "Jurisprudence",
        "Lots d'action",
    ]
    for base in BASES:
        assert sum(p.type == "title" for p in base.props) == 1


def test_subject_mandatory_properties():
    ex = BASES_BY_KEY["exigences"].types()
    assert ex["Statut validation"] == "select"
    assert ex["Commentaire relecteur"] == "rich_text"
    assert ex["Libellé"] == "title"
    lots = BASES_BY_KEY["lots"].types()
    assert {"Responsable", "Échéance", "Avancement"} <= set(lots)
    statuses = next(p for p in BASES_BY_KEY["exigences"].props if p.name == "Statut validation")
    assert statuses.options == VALIDATION_STATUSES


def test_every_base_is_related_and_pairs_are_unique():
    pairs = {frozenset((r.a, r.b)) for r in RELATIONS}
    assert len(pairs) == len(RELATIONS)
    connected = {k for r in RELATIONS for k in (r.a, r.b)}
    assert connected == set(BASES_BY_KEY)


def test_relation_names_do_not_collide_with_properties():
    for base in BASES:
        own = {p.name for p in base.props}
        rel_names = {r.prop_on(base.key) for r in RELATIONS if base.key in (r.a, r.b)}
        assert not own & rel_names


def test_libelle_is_encoded_as_title_not_rich_text():
    # The starter code sent Libellé as rich_text, which Notion rejects.
    props = build_properties(BASES_BY_KEY["exigences"].types(), {"Libellé": "Chiffrer"})
    assert "title" in props["Libellé"]
    assert "rich_text" not in props["Libellé"]


def test_unknown_property_is_rejected():
    with pytest.raises(KeyError):
        build_properties({"A": "title"}, {"B": "x"})


def test_long_rich_text_is_chunked():
    value = encode_value("rich_text", "x" * 4500)["rich_text"]
    assert [len(v["text"]["content"]) for v in value] == [2000, 2000, 500]


@pytest.mark.parametrize(
    ("ptype", "value"),
    [("select", None), ("date", None), ("url", ""), ("number", None)],
)
def test_empty_values_clear_the_property(ptype, value):
    encoded = encode_value(ptype, value)
    assert encoded[ptype] is None


def test_decode_roundtrip_shapes():
    assert (
        decode_value({"type": "title", "title": [{"plain_text": "a"}, {"plain_text": "b"}]}) == "ab"
    )
    assert decode_value({"type": "select", "select": {"name": "Validée"}}) == "Validée"
    assert decode_value({"type": "relation", "relation": [{"id": "p1"}]}) == ["p1"]
    assert decode_value({"type": "date", "date": None}) is None
