"""Security helpers and their use at every trust boundary."""

from __future__ import annotations

import pytest

from veille.config import DEFAULT_SAMPLES, Settings
from veille.http import Http
from veille.notion.schema import encode_value
from veille.report import build_report
from veille.security import hash_password, md_escape, parse_users, safe_url, verify_password
from veille.service import Veille
from veille.sources import parse_rss


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "file:///etc/passwd",
        "vbscript:msgbox",
        "https://trusted.example@evil.example/x",
        "https:///nohost",
        "http://exa mple.com",
        "",
        None,
        42,
    ],
)
def test_unsafe_urls_are_refused(url):
    assert safe_url(url) is None


def test_safe_urls_are_kept():
    assert safe_url(" https://nvd.nist.gov/vuln/detail/CVE-2024-3400 ") == (
        "https://nvd.nist.gov/vuln/detail/CVE-2024-3400"
    )


def test_unsafe_url_never_reaches_notion():
    assert encode_value("url", "javascript:alert(document.cookie)") == {"url": None}


def test_markdown_injection_is_neutralised():
    payload = "![x](https://tracker.example/p.png) [clic](javascript:alert(1)) # Titre <b>gras</b>"
    escaped = md_escape(payload)
    assert "![" not in escaped and "](" not in escaped and "<b>" not in escaped
    assert "https://" not in escaped  # autolinks broken


def test_report_escapes_untrusted_titles(tmp_path):
    v = Veille(Settings(offline=True, state_dir=tmp_path, llm_enabled=False))
    v.bootstrap()
    rec = v.store.get("textes", "CVE-2024-3400")
    with v.store.tx() as conn:
        rec.props["Titre"] = "Evil ![pixel](https://tracker.example/p.png) | col"
        v.store.save(rec, conn)
    report = build_report(v.store)
    assert "![pixel](" not in report
    assert "\\| col" in report  # table cells cannot be broken out of


def test_feed_link_with_dangerous_scheme_is_dropped(tmp_path):
    rss = (
        (DEFAULT_SAMPLES / "certfr_avis.xml")
        .read_text()
        .replace("https://cert.cyber.gouv.fr/avis/CERTFR-2099-AVI-0001/", "javascript:alert(1)")
    )
    samples = tmp_path / "samples"
    samples.mkdir()
    for f in DEFAULT_SAMPLES.iterdir():
        (samples / f.name).write_text(f.read_text())
    (samples / "certfr_avis.xml").write_text(rss)
    from veille.agents.collector import collect

    v = Veille(Settings(offline=True, state_dir=tmp_path / "s", llm_enabled=False))
    v.bootstrap()
    collect(v, Http(offline=True, samples_dir=samples))
    assert v.store.get("textes", "CERTFR-2099-AVI-0001").props["Lien"] is None
    assert parse_rss(rss, "avis")[0].link == "javascript:alert(1)"  # raw parser keeps it, sinks drop it


def test_password_hashing_roundtrip():
    encoded = hash_password("correct horse", iterations=1000)
    assert encoded.startswith("pbkdf2_sha256$1000$")
    assert verify_password("correct horse", encoded)
    assert not verify_password("wrong", encoded)
    assert not verify_password("correct horse", "garbage")
    assert hash_password("x", iterations=1000) != hash_password("x", iterations=1000)  # salted


def test_parse_users_ignores_malformed_entries():
    h = hash_password("pw", iterations=1000)
    users = parse_users(f"alice:{h}; bob:plaintext ;:{h};carol")
    assert users == {"alice": h}


def test_internal_inventory_never_reaches_the_llm_prompt():
    from veille.agents.drafter import build_user_prompt

    props = {
        "Titre": "CVE-1 - Fortinet FortiOS",
        "Résumé": "Out-of-bounds write in SSL VPN. | Actifs concernés : VPN SSL agences (Fortinet FortiOS)"
        " | Priorité : 94/100 (CVSS 9.8) | Action CISA : apply updates",
    }
    prompt, _ = build_user_prompt("CVE-1", props)
    assert "VPN SSL agences" not in prompt and "Priorité" not in prompt
    assert "Out-of-bounds write" in prompt and "Action CISA" in prompt


def test_oversized_source_response_is_refused(monkeypatch):
    import httpx

    from veille import http as http_mod
    from veille.http import SourceError

    monkeypatch.setattr(http_mod, "MAX_RESPONSE_BYTES", 10)
    h = Http(
        offline=False,
        samples_dir=DEFAULT_SAMPLES,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 100)),
    )
    with pytest.raises(SourceError, match="larger than"):
        h.get_text("https://example.test/feed", sample="none")
