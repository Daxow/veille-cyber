import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collector"))
import notify  # noqa: E402


def test_only_new_major_items_are_sent(tmp_path, monkeypatch):
    base = {"summary": "s", "url": "https://e.x", "sources": [{"name": "CERT-FR"}], "first_seen": "2026-12-10T10:00:00Z", "domains": ["cyber"]}
    items = [
        {**base, "title": "kev", "kev": True, "severity": "critique", "reliability": 5},
        {**base, "title": "low", "kev": False, "severity": "haute", "reliability": 5},
        {**base, "title": "old", "kev": True, "severity": "critique", "reliability": 5, "first_seen": "2026-12-09T10:00:00Z"},
        {**base, "title": "unsure", "kev": False, "severity": "critique", "reliability": 3},
        {**base, "title": "ia", "kev": False, "severity": "critique", "reliability": 5, "domains": ["ia"]},
    ]
    f = tmp_path / "items.json"
    f.write_text(json.dumps({"generated": "2026-12-10T10:00:00Z", "items": items}))
    sent = []

    class R:
        def raise_for_status(self):
            pass

    monkeypatch.setattr(notify.requests, "post", lambda url, json, **_: sent.append(json) or R())
    monkeypatch.setenv("NTFY_TOPIC", "t")
    monkeypatch.setattr(sys, "argv", ["notify", str(f)])
    notify.main()
    assert [p["title"] for p in sent] == ["Exploitée : kev"]
