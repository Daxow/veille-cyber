"""Collecte, dédoublonnage et notation des actualités cyber.

Usage : python collector/collect.py [--data data] [--days 30]
Produit data/items.json (actualités) et data/sources.json (état des sources).
"""
from __future__ import annotations

import argparse
import calendar
import functools
import hashlib
import html
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from classify import CVE_RE, ai_category, classify, domain_scores, domains_for, main_category, normalize  # noqa: E402
from sources import SOURCES  # noqa: E402

UA = "Mozilla/5.0 (compatible; veille-cyber/1.0; +https://github.com/)"
TIMEOUT = 25
SOURCE_DOMAINS = {s["name"]: s.get("domains", ["cyber"]) for s in SOURCES}
FILTERED_SOURCES = {s["name"] for s in SOURCES if s.get("filter")}


def story_domains(story: dict) -> list[str]:
    """Domaines d'une actualité regroupée. Ils se décident sur le titre affiché et la source qui le porte
    (la première), pas sur l'union des sources : un regroupement ne bascule pas de veille par contagion."""
    names = [x["name"] for x in story["sources"]]
    if "CISA KEV" in names:
        return ["cyber"]
    lead = names[0]
    own = list(SOURCE_DOMAINS.get(lead, story.get("domains", ["cyber"])))
    got = domains_for(story["title"], story["summary"], own, lead in FILTERED_SOURCES)
    if got:
        return got
    # source généraliste sans signal net : un seul domaine (score, sinon sources spécialisées majoritaires)
    cyber, ai = domain_scores(story["title"], story["summary"])
    if ai != cyber:
        return ["ia"] if ai > cyber else ["cyber"]
    spec = [SOURCE_DOMAINS[n][0] for n in names if len(SOURCE_DOMAINS.get(n, ())) == 1]
    return ["ia"] if spec.count("ia") > spec.count("cyber") else ["cyber"]


ADVISORY_SOURCES = {s["name"] for s in SOURCES if s.get("hint") in ("alerte", "avis")}
DATA_VERSION = 4  # à incrémenter quand le format ou le regroupement change (repart de zéro)
SEVERITY_RULES = 3  # à incrémenter quand les règles de gravité changent : l'historique est réévalué, sans repartir de zéro
HINTS = {s["name"]: s.get("hint") for s in SOURCES}
SEVERITY_RANK = {"critique": 3, "haute": 2, "moyenne": 1, "info": 0}
STOPWORDS = set(
    "the a an of to in on for and or with by from at is are be as its new de la le les des du un une "
    "et en pour par sur au aux dans est sont avec qui que plus via after over how why what".split()
)

# ---------------------------------------------------------------- utilitaires

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@functools.lru_cache(maxsize=None)
def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# Emojis et pictogrammes : jamais affichés sur le site (choix de DA).
EMOJI = re.compile(
    "[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U00002B00-\U00002BFF\U0001F1E6-\U0001F1FF"
    "\U00002300-\U000023FF\U000025A0-\U000025FF\U00003030\U0000303D"
    "\U00003297\U00003299\U0000FE0F\U0000200D\U000020E3\U0001F3FB-\U0001F3FF]"
)


def clean_text(raw: str, limit: int = 420) -> str:
    text = re.sub(r"<[^>]+>", " ", raw or "")
    text = html.unescape(text)
    text = EMOJI.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"The post .* appeared first on .*$", "", text).strip()
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + "…"
    return text


def canonical_url(url: str) -> str:
    parts = urlsplit(url.strip())
    query = [(k, v) for k, v in parse_qsl(parts.query) if not k.lower().startswith(("utm_", "fbclid", "gclid"))]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower() or "https", parts.netloc.lower().removeprefix("www."), path, urlencode(query), ""))


def make_id(url: str) -> str:
    return hashlib.sha1(canonical_url(url).encode()).hexdigest()[:12]


@functools.lru_cache(maxsize=None)
def title_tokens(title: str) -> frozenset[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-]+", normalize(title))
    return frozenset(w for w in words if w not in STOPWORDS and len(w) > 2)


def similar(a: set[str], b: set[str]) -> bool:
    if len(a) < 3 or len(b) < 3:
        return False
    inter = len(a & b)
    return inter / len(a | b) >= 0.5 or inter / min(len(a), len(b)) >= 0.75


def entry_date(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        t = entry.get(key)
        if t:
            return datetime.fromtimestamp(calendar.timegm(t), tz=timezone.utc)
    return None

# ---------------------------------------------------------------- récupération

def fetch(url: str) -> bytes:
    resp = requests.get(url, headers={"User-Agent": UA, "Accept": "*/*"}, timeout=TIMEOUT)
    resp.raise_for_status()
    return resp.content


INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
HTML_ENTITY = re.compile(r"&([a-zA-Z][a-zA-Z0-9]*);")
XML_ENTITIES = {"amp", "lt", "gt", "quot", "apos"}


def _entity_to_numeric(m: re.Match) -> str:
    name = m.group(1)
    if name in XML_ENTITIES:
        return m.group(0)
    char = html.unescape(m.group(0))
    return f"&#{ord(char)};" if len(char) == 1 else f"&amp;{name};"


BARE_AMP = re.compile(r"&(?!(?:[a-zA-Z][a-zA-Z0-9]*|#\d+|#x[0-9a-fA-F]+);)")


def read_rss(src: dict, content: bytes) -> list[dict]:
    feed = feedparser.parse(content)
    text = content.decode("utf-8", "replace")
    if feed.bozo and not feed.entries:
        # flux mal formé : on retire les caractères interdits et les « & » non échappés, puis on réessaie
        text = BARE_AMP.sub("&amp;", INVALID_XML.sub("", text))
        text = HTML_ENTITY.sub(_entity_to_numeric, text)  # &nbsp; &eacute;… inconnus en XML
        feed = feedparser.parse(text.encode("utf-8"))
    if feed.bozo and not feed.entries:
        detail = ""
        m = re.search(r":(\d+):(\d+):", str(feed.bozo_exception))
        if m:  # extrait de la ligne fautive, pour diagnostiquer dans le journal
            lines = text.splitlines()
            ln, col = int(m.group(1)), int(m.group(2))
            if 0 < ln <= len(lines):
                detail = " near " + repr(lines[ln - 1][max(0, col - 40):col + 40])
        raise ValueError(f"flux illisible : {feed.bozo_exception}{detail}")
    items = []
    for e in feed.entries:
        link = e.get("link")
        title = clean_text(e.get("title", ""), 300)
        if not link or not title:
            continue
        summary = clean_text(e.get("summary") or (e.get("content") or [{}])[0].get("value", ""))
        domains = domains_for(title, summary, src.get("domains", ["cyber"]), bool(src.get("filter")))
        if not domains:
            continue
        items.append({"title": title, "url": link, "summary": summary, "published": entry_date(e), "domains": domains})
    return items


def kev_product(v: dict) -> str:
    vendor, product = v.get("vendorProject", "").strip(), v.get("product", "").strip()
    return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}".strip()


def kev_recent(cve: str) -> bool:
    """Une vieille faille ajoutée tardivement au catalogue KEV n'est pas une urgence du jour."""
    try:
        return int(cve.split("-")[1]) >= now_utc().year - 1
    except (IndexError, ValueError):
        return False


def read_kev(src: dict, content: bytes, days: int) -> tuple[list[dict], set[str]]:
    data = json.loads(content)
    all_cves = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
    limit = now_utc() - timedelta(days=days)
    items = []
    for v in data.get("vulnerabilities", []):
        added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if added < limit:
            continue
        ransom = " Utilisée dans des campagnes de rançongiciel." if v.get("knownRansomwareCampaignUse") == "Known" else ""
        items.append({
            "title": f"{kev_product(v)} : faille {v['cveID']} activement exploitée",
            "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            "summary": clean_text(f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} Action requise : {v.get('requiredAction', '')} "
                                  f"(échéance CISA {v.get('dueDate', '?')}).{ransom}"),
            "published": added + timedelta(hours=12),
            "forced": {"categories": ["exploitation", "vulnerabilite"], "severity": "critique" if ransom and kev_recent(v["cveID"]) else "haute"},
            "domains": ["cyber"],
        })
    return items, all_cves


def collect_source(src: dict, days: int) -> dict:
    start = time.time()
    try:
        content, errors = None, []
        for url in src.get("urls", [src["url"]]):
            try:
                content = fetch(url)
                if src["kind"] == "rss" and content.lstrip()[:200].lower().startswith((b"<!doctype html", b"<html")):
                    raise ValueError(f"{url} renvoie une page HTML, pas un flux")
                break
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")
            content = None
        if content is None:
            raise RuntimeError(" | ".join(errors))
        kev = set()
        if src["kind"] == "cisa_kev":
            items, kev = read_kev(src, content, days)
        else:
            items = read_rss(src, content)
        return {"src": src, "items": items, "kev": kev, "ok": True, "error": None, "ms": int((time.time() - start) * 1000)}
    except Exception as exc:  # une source en panne ne doit pas bloquer les autres
        return {"src": src, "items": [], "kev": set(), "ok": False, "error": f"{type(exc).__name__}: {exc}"[:200],
                "ms": int((time.time() - start) * 1000)}

# ---------------------------------------------------------------- fusion

def reliability(story: dict) -> int:
    tiers = [s["tier"] for s in story["sources"]]
    score = max(tiers)
    names = {s["name"].split(" ")[0] for s in story["sources"]}
    if len(names) >= 2:
        score += 1
    if story.get("kev") or (any(t >= 4 for t in tiers) and min(tiers) < 4):
        score += 1
    return max(1, min(5, score))


def to_story(src: dict, item: dict, now: datetime) -> dict:
    info = classify(item["title"], item["summary"], src.get("hint"))
    if item.get("forced"):
        info.update(item["forced"])
    published = item["published"] or now
    if published > now + timedelta(hours=1):  # dates fantaisistes dans certains flux
        published = now
    return {
        "id": make_id(item["url"]),
        "title": item["title"],
        "url": item["url"],
        "summary": item["summary"],
        "lang": src["lang"],
        "published": iso(published),
        "first_seen": iso(now),
        "sources": [{"name": src["name"], "url": item["url"], "tier": src["tier"], "lang": src["lang"]}],
        "domains": item.get("domains") or src.get("domains", ["cyber"]),
        **info,
    }


def find_match(story: dict, stories: list[dict], index_url: dict) -> dict | None:
    for s in story["sources"]:
        hit = index_url.get(canonical_url(s["url"]))
        if hit:
            return hit
    pub = parse_iso(story["published"])
    toks = title_tokens(story["title"])
    names = {x["name"] for x in story["sources"]}
    for other in stories:
        if abs(parse_iso(other["published"]) - pub) > timedelta(days=4):
            continue
        if names & {x["name"] for x in other["sources"]}:
            continue
        same_cve = story["cves"] and other["cves"] and story["cves"][0] in other["cves"] and len(story["cves"]) <= 3
        if same_cve or similar(toks, title_tokens(other["title"])):
            return other
    return None


def merge(into: dict, new: dict) -> None:
    known = {canonical_url(s["url"]) for s in into["sources"]}
    for s in new["sources"]:
        if canonical_url(s["url"]) not in known:
            into["sources"].append(s)
    # la source la plus fiable devient la source principale
    if new["sources"][0]["tier"] > into["sources"][0]["tier"]:
        into.update(title=new["title"], url=new["url"], summary=new["summary"] or into["summary"], lang=new["lang"])
        into["sources"].sort(key=lambda s: -s["tier"])
    into["categories"] = list(dict.fromkeys(into["categories"] + new["categories"]))
    if "actualite" in into["categories"] and len(into["categories"]) > 1:
        into["categories"].remove("actualite")
    into["cves"] = sorted(set(into["cves"]) | set(new["cves"]))
    if SEVERITY_RANK[new["severity"]] > SEVERITY_RANK[into["severity"]]:
        into["severity"] = new["severity"]
    into["domains"] = sorted(set(into.get("domains", ["cyber"])) | set(new.get("domains", ["cyber"])))
    into["published"] = min(into["published"], new["published"])


GENERIC_CAPS = set("""
microsoft google apple windows linux android chrome cisa fbi nsa anssi cert security cyber hackers hacker ransomware
data attack attacks breach update updates patch patches flaw flaws vulnerability vulnerabilities critical new report
week weekly news cybersecurity cybersecurite cyberattaque cyberattack france french europe european russian china
chinese north korean iran iranian state government police europol amazon meta openai cloud agent agents
multiples multiple vulnerabilite vulnerabilites bulletin avis alerte point situation stormcast
monday tuesday wednesday thursday friday saturday sunday lundi mardi mercredi jeudi vendredi samedi dimanche
january february march april june july august september october november december
janvier fevrier mars avril juin juillet aout septembre octobre novembre decembre
""".split())


@functools.lru_cache(maxsize=None)
def entity_tokens(title: str) -> frozenset[str]:
    """Noms propres probables du titre (marques, produits, groupes) : majuscule ou chiffre."""
    out = set()
    for word in re.findall(r"[\w][\w\-\.]*[\w]", title):
        if len(word) < 4 or not (word[0].isupper() or any(c.isdigit() for c in word) or any(c.isupper() for c in word[1:])):
            continue
        n = normalize(word)
        if n not in GENERIC_CAPS and n not in STOPWORDS and not re.fullmatch(r"\d+|20\d\d", n):
            out.add(n)
    return frozenset(out)


def _sources(story: dict) -> set[str]:
    return {x["name"] for x in story["sources"]}


def consolidate(stories: list[dict]) -> list[dict]:
    """Second regroupement : articles d'un même sujet partageant un nom rare (y compris FR/EN).

    Regroupement glouton autour d'un article de tête (pas de chaînage A~B~C), jamais deux
    articles d'une même source, et un article CISA KEV ne se regroupe que sur la même CVE.
    """
    ents = {id(s): entity_tokens(s["title"]) for s in stories}
    toks = {id(s): title_tokens(s["title"]) for s in stories}
    df: dict[str, int] = {}
    for e in ents.values():
        for t in e:
            df[t] = df.get(t, 0) + 1

    def compatible(a: dict, b: dict) -> bool:
        if _sources(a) & _sources(b):
            return False
        if abs(parse_iso(a["published"]) - parse_iso(b["published"])) > timedelta(hours=48):
            return False
        shared_cve = set(a["cves"]) & set(b["cves"])
        if a["cves"] and b["cves"] and not shared_cve:
            return False
        if shared_cve:
            return True
        if "CISA KEV" in _sources(a) or "CISA KEV" in _sources(b):
            return False
        rare = {t for t in ents[id(a)] & ents[id(b)] if df[t] <= 6}
        if not rare:
            return False
        shared_other = len((toks[id(a)] & toks[id(b)]) - ents[id(a)]) >= 1
        return a["lang"] != b["lang"] or shared_other or len(rare) >= 2

    order = sorted(stories, key=lambda s: (-max(x["tier"] for x in s["sources"]), s["published"]))
    heads: list[dict] = []
    for story in order:
        for head in heads:
            if compatible(head, story):
                merge(head, story)
                head["first_seen"] = min(head["first_seen"], story["first_seen"])
                break
        else:
            heads.append(story)
    return heads


def rescore_severity(story: dict) -> None:
    """Réévalue la gravité d'un article déjà en historique avec les règles actuelles (la règle KEV s'applique ensuite)."""
    names = [x["name"] for x in story["sources"]]
    if names == ["CISA KEV"]:
        story["severity"] = "haute"
        return
    hint = next((HINTS.get(n) for n in names if HINTS.get(n)), None)
    story["severity"] = classify(story["title"], story.get("summary", ""), hint)["severity"]


def build(results: list[dict], previous: list[dict], days: int, now: datetime) -> list[dict]:
    limit = now - timedelta(days=days)
    stories = [s for s in previous if parse_iso(s["published"]) >= limit]
    index_url = {canonical_url(src["url"]): s for s in stories for src in s["sources"]}
    kev = set().union(*(r["kev"] for r in results)) if results else set()

    # sources officielles d'abord : elles deviennent la référence des regroupements
    for res in sorted(results, key=lambda r: -r["src"]["tier"]):
        for item in res["items"]:
            story = to_story(res["src"], item, now)
            if parse_iso(story["published"]) < limit:
                continue
            match = find_match(story, stories, index_url)
            if match:
                merge(match, story)
            else:
                stories.append(match := story)
            for s in match["sources"]:
                index_url[canonical_url(s["url"])] = match

    stories = consolidate(stories)
    for s in stories:
        exploited = [c for c in s["cves"] if c in kev]
        s["kev"] = bool(exploited) or "CISA KEV" in {x["name"] for x in s["sources"]}
        if s["kev"]:
            # Critique seulement si la faille est récente et que l'exploitation est aussi relayée hors du catalogue
            # (presse, CERT) : le catalogue seul liste beaucoup de produits de niche.
            # L'article doit porter sur la faille (CVE dans le titre) : un bulletin ou un guide qui la cite en passant
            # reste « haute ».
            names = {x["name"] for x in s["sources"]}
            relayed = bool(names - {"CISA KEV"})
            about = {c.upper() for c in CVE_RE.findall(s["title"])} | (set(exploited) if "CISA KEV" in names else set())
            best = "critique" if relayed and any(kev_recent(c) and c in about for c in exploited) else "haute"
            if SEVERITY_RANK[best] > SEVERITY_RANK[s["severity"]]:
                s["severity"] = best
            if "exploitation" not in s["categories"]:
                s["categories"].insert(0, "exploitation")
        s["reliability"] = reliability(s)
        advisory = any(x["name"] in ADVISORY_SOURCES for x in s["sources"])
        s["domains"] = story_domains(s)
        s["cat"] = main_category(s["title"], s["summary"], s["categories"], s["kev"], advisory) if "cyber" in s["domains"] else None
        s["cat_ia"] = ai_category(s["title"], s["summary"], s["sources"][0]["name"]) if "ia" in s["domains"] else None
        s["official"] = any(x["tier"] >= 4 for x in s["sources"])
    stories.sort(key=lambda s: s["published"], reverse=True)
    return stories

# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--days", type=int, default=30)
    args = ap.parse_args()
    data_dir = Path(args.data)
    data_dir.mkdir(parents=True, exist_ok=True)
    items_path = data_dir / "items.json"
    previous = []
    if items_path.exists():
        old = json.loads(items_path.read_text())
        if old.get("version") == DATA_VERSION:
            previous = old["items"]
            if old.get("severity_rules") != SEVERITY_RULES:
                for st in previous:
                    rescore_severity(st)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda s: collect_source(s, args.days), SOURCES))

    now = now_utc()
    stories = build(results, previous, args.days, now)
    status = [{"name": r["src"]["name"], "url": r["src"]["url"], "lang": r["src"]["lang"], "tier": r["src"]["tier"],
               "domains": r["src"].get("domains", ["cyber"]),
               "ok": r["ok"], "count": len(r["items"]), "error": r["error"], "ms": r["ms"]} for r in results]

    items_path.write_text(json.dumps({"version": DATA_VERSION, "severity_rules": SEVERITY_RULES, "generated": iso(now), "count": len(stories), "items": stories},
                                     ensure_ascii=False, separators=(",", ":")))
    (data_dir / "sources.json").write_text(json.dumps({"generated": iso(now), "sources": status},
                                                      ensure_ascii=False, indent=1))
    ok = sum(r["ok"] for r in results)
    by_dom = {d: sum(d in s["domains"] for s in stories) for d in ("cyber", "ia")}
    print(f"{ok}/{len(results)} sources OK, {len(stories)} actualités (cyber {by_dom['cyber']}, IA {by_dom['ia']})")
    for r in sorted(results, key=lambda r: (r["ok"], len(r["items"]))):
        state = f"{len(r['items']):4d}" if r["ok"] else "ÉCHEC"
        print(f"  {state}  {r['src']['name']}" + ("" if r["ok"] else f" : {r['error']}"))
    if os.environ.get("CLASSIFY_REPORT"):
        import random
        rnd = random.Random(1)
        for dom, key in (("ia", "cat_ia"), ("cyber", "cat")):
            pool = [x for x in stories if x["domains"] == [dom]]
            print(f"--- échantillon {dom} ({len(pool)})")
            for x in rnd.sample(pool, min(40, len(pool))):
                print(f"  [{x[key]}] {x['title'][:110]} | {x['sources'][0]['name']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
