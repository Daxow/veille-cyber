import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collector"))
import collect  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
SRC_CERT = {"name": "CERT-FR Alertes", "url": "x", "lang": "fr", "tier": 4, "kind": "rss", "hint": "alerte"}
SRC_MEDIA = {"name": "Example News", "url": "y", "lang": "en", "tier": 3, "kind": "rss", "filter": True}
SRC_FR = {"name": "Autre Média", "url": "w", "lang": "fr", "tier": 3, "kind": "rss"}
SRC_KEV = {"name": "CISA KEV", "url": "z", "lang": "en", "tier": 4, "kind": "cisa_kev"}


def results(monkeypatch):
    files = {"x": "certfr.xml", "y": "media.xml", "z": "kev.json", "w": "media2.xml"}
    monkeypatch.setattr(collect, "fetch", lambda url: (FIX / files[url]).read_bytes())
    monkeypatch.setattr(collect, "now_utc", lambda: NOW)
    return [collect.collect_source(s, 30) for s in (SRC_MEDIA, SRC_CERT, SRC_KEV, SRC_FR)]


def test_merge_and_scoring(monkeypatch):
    stories = collect.build(results(monkeypatch), [], 30, NOW)
    titles = [s["title"] for s in stories]
    assert not any("laptops" in t for t in titles)  # filtré : hors sujet

    forti = [s for s in stories if "CVE-2026-1111" in s["cves"]]
    assert len(forti) == 1, titles  # CERT-FR + média fusionnés
    f = forti[0]
    assert f["sources"][0]["name"] == "CERT-FR Alertes"  # la source officielle est la référence
    assert len(f["sources"]) == 2
    assert f["kev"] and f["severity"] == "critique"
    assert f["reliability"] == 5

    europol = [s for s in stories if "Europol" in s["title"]]
    assert len(europol) == 1 and europol[0]["cat"] == "justice"
    assert "defense" in europol[0]["categories"]

    nestle = [s for s in stories if "Nestl" in s["title"]]
    assert len(nestle) == 1 and len(nestle[0]["sources"]) == 2  # regroupement EN + FR

    # deux avis distincts d'une même source ne sont jamais fusionnés
    multi = [s for s in stories if s["title"].startswith("Multiples vuln") and "Autre" in s["sources"][0]["name"]]
    assert len(multi) == 2 and all(len(s["sources"]) == 1 for s in multi)

    ivanti = [s for s in stories if "CVE-2026-2222" in s["cves"]]
    assert ivanti and ivanti[0]["categories"][0] == "exploitation"
    assert "rançongiciel" in ivanti[0]["summary"]


def test_rerun_keeps_first_seen(monkeypatch):
    first = collect.build(results(monkeypatch), [], 30, NOW)
    seen = {s["id"]: s["first_seen"] for s in first}
    later = NOW.replace(hour=15)
    second = collect.build(results(monkeypatch), json.loads(json.dumps(first)), 30, later)
    assert len(second) == len(first)
    assert all(seen[s["id"]] == s["first_seen"] for s in second)
    assert all(len(s["sources"]) == len({x["url"] for x in s["sources"]}) for s in second)


def test_broken_source_is_reported(monkeypatch):
    def boom(url):
        raise TimeoutError("trop long")
    monkeypatch.setattr(collect, "fetch", boom)
    r = collect.collect_source(SRC_MEDIA, 30)
    assert not r["ok"] and "trop long" in r["error"]


def test_emojis_are_removed():
    from collect import clean_text
    assert clean_text("🚨 Faille critique 🔥 dans Chrome ✅") == "Faille critique dans Chrome"
    assert clean_text("Rapport 🇫🇷 : 👨‍💻 attaques") == "Rapport : attaques"
    assert clean_text("Microsoft® et l'IA → résultats") == "Microsoft® et l'IA → résultats"
