"""Liste les fonds d'écran présents dans site/bg (N.webp + N-m.webp facultatif) pour le sélecteur du site."""
import json
import re
import sys
from pathlib import Path

folder = Path(sys.argv[1] if len(sys.argv) > 1 else "site/bg")
key = lambda p: (int(m.group()) if (m := re.match(r"\d+", p.stem)) else 10**9, p.stem)
desk = sorted((p for p in folder.glob("*.webp") if not p.stem.endswith("-m")), key=key)
out = [{"d": p.name, "m": (p.stem + "-m.webp") if (folder / f"{p.stem}-m.webp").exists() else p.name} for p in desk]
(folder / "list.json").write_text(json.dumps(out), encoding="utf-8")
print(f"{len(out)} fonds d'écran")
