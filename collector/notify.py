"""Notifications push gratuites via ntfy.sh pour les nouvelles alertes majeures.

Activé seulement si le secret NTFY_TOPIC est défini dans le dépôt.
Envoie les actualités apparues lors de cette collecte qui sont :
  - une faille activement exploitée (CISA KEV ou mention explicite), ou
  - critiques avec une fiabilité >= 4.
"""
import json
import os
import sys
from pathlib import Path

import requests

MAX_PER_RUN = 5


def main() -> int:
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    if not topic:
        print("NTFY_TOPIC non défini : pas de notification.")
        return 0
    server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
    site = os.environ.get("SITE_URL", "")
    data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else "data/items.json").read_text())
    fresh = [i for i in data["items"] if i["first_seen"] == data["generated"]]
    important = [i for i in fresh if "cyber" in i["domains"] and (i["kev"] or i["severity"] == "critique") and i["reliability"] >= 4]
    def send(payload: dict) -> None:
        try:
            requests.post(server, json={"topic": topic, **payload}, timeout=15).raise_for_status()
        except requests.RequestException as exc:
            print(f"notification échouée : {exc}")

    for item in important[:MAX_PER_RUN]:
        sources = ", ".join(s["name"] for s in item["sources"][:3])
        payload = {
            "title": ("Exploitée : " if item["kev"] else "Critique : ") + item["title"][:120],
            "message": f"{item['summary'][:300]}\nSources : {sources} · fiabilité {item['reliability']}/5",
            "priority": 4 if item["kev"] else 3,
            "click": item["url"],
        }
        if site:
            payload["actions"] = [{"action": "view", "label": "Ouvrir la veille", "url": site}]
        send(payload)  # pas de « tags » ntfy : ils s'affichent en emojis
    if len(important) > MAX_PER_RUN:
        send({"message": f"… et {len(important) - MAX_PER_RUN} autres alertes majeures.", "click": site or None})
    print(f"{len(important)} alerte(s) envoyée(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
