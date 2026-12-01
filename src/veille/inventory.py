"""Asset inventory: only vulnerabilities touching our assets become watch items.

The inventory is a TOML file (stdlib tomllib, no dependency):

    [[asset]]
    id = "moveit"
    name = "Plateforme d'échange de fichiers (MOVEit Transfer)"
    cpe = ["progress:moveit_transfer"]          # vendor:product as in NVD CPEs
    kev_vendor = ["progress"]                    # matched against KEV vendorProject
    kev_product = ["moveit transfer"]            # matched against KEV product
    keywords = ["moveit"]                        # matched against CERT-FR titles
    exposure = "Internet"                        # Internet | Interne
    criticality = "Haute"
    data = ["Données personnelles"]
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from veille.sources.kev import KevEntry


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    cpe: tuple[tuple[str, str], ...] = ()
    kev_vendor: tuple[str, ...] = ()
    kev_product: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    exposure: str = "Interne"
    criticality: str = "Moyenne"
    data: tuple[str, ...] = ()

    @property
    def internet_facing(self) -> bool:
        return self.exposure.lower() == "internet"


@dataclass
class Inventory:
    assets: list[Asset] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> Inventory:
        if not path.is_file():
            return cls()
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        assets = []
        for a in raw.get("asset", []):
            cpe = tuple(tuple(x.lower().split(":", 1)) for x in a.get("cpe", []) if ":" in x)
            assets.append(
                Asset(
                    id=a["id"],
                    name=a.get("name", a["id"]),
                    cpe=cpe,  # type: ignore[arg-type]
                    kev_vendor=tuple(_norm(x) for x in a.get("kev_vendor", [])),
                    kev_product=tuple(_norm(x) for x in a.get("kev_product", [])),
                    keywords=tuple(_norm(x) for x in a.get("keywords", [])),
                    exposure=a.get("exposure", "Interne"),
                    criticality=a.get("criticality", "Moyenne"),
                    data=tuple(a.get("data", [])),
                )
            )
        return cls(assets)

    def match_cpe(self, products: set[tuple[str, str]]) -> list[Asset]:
        return [a for a in self.assets if any(p in products for p in a.cpe)]

    def match_kev(self, entry: KevEntry) -> list[Asset]:
        vendor, product = _norm(entry.vendor), _norm(entry.product)
        return [
            a
            for a in self.assets
            if any(v and v in vendor for v in a.kev_vendor) and any(p and p in product for p in a.kev_product)
        ]

    def match_text(self, text: str) -> list[Asset]:
        norm = f" {_norm(text)} "
        return [a for a in self.assets if any(k and f" {k} " in norm for k in a.keywords)]
