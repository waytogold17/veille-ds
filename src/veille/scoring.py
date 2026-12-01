"""Transparent priority score: severity x likelihood, with explicit reasons.

    impact     = CVSS / 10                     (5.0 assumed while NVD has not scored it)
    likelihood = 1.0 if in CISA KEV (exploitation observed) else EPSS
    score      = 100 x impact x (0.3 + 0.7 x likelihood)

The 0.3 floor keeps a critical but not-yet-exploited flaw visible; the 0.7
weight lets real-world exploitation dominate, as KEV/EPSS-based
prioritisation recommends. An actively exploited flaw on an Internet-facing
asset of our inventory is always "Critique".

Thresholds: >= 70 Critique, >= 40 Haute, >= 20 Moyenne, else Basse.
"""

from __future__ import annotations

from dataclasses import dataclass, field

THRESHOLDS = ((70, "Critique"), (40, "Haute"), (20, "Moyenne"))
DEFAULT_CVSS = 5.0


@dataclass
class Score:
    value: int
    gravite: str
    reasons: list[str] = field(default_factory=list)

    def explain(self) -> str:
        return f"{self.value}/100 ({'; '.join(self.reasons)})"


def gravite_for(value: float) -> str:
    for threshold, label in THRESHOLDS:
        if value >= threshold:
            return label
    return "Basse"


def score(
    cvss: float | None,
    epss: float | None,
    kev: bool,
    *,
    internet_facing_asset: bool = False,
) -> Score:
    reasons = []
    if cvss is None:
        impact = DEFAULT_CVSS / 10
        reasons.append(f"CVSS non publié, {DEFAULT_CVSS} par défaut")
    else:
        impact = max(0.0, min(float(cvss), 10.0)) / 10
        reasons.append(f"CVSS {cvss}")
    if kev:
        likelihood = 1.0
        reasons.append("exploitation avérée (CISA KEV)")
    else:
        likelihood = max(0.0, min(float(epss or 0.0), 1.0))
        reasons.append(f"EPSS {likelihood:.1%}" if epss is not None else "EPSS inconnu")
    value = round(100 * impact * (0.3 + 0.7 * likelihood))
    label = gravite_for(value)
    if kev and internet_facing_asset and label != "Critique":
        label = "Critique"
        reasons.append("actif exposé sur Internet")
    return Score(value=value, gravite=label, reasons=reasons)
