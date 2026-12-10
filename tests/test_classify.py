import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from classify import ai_category, domains_for  # noqa: E402

BOTH = ["cyber", "ia"]


@pytest.mark.parametrize("title,src,filtered,expected", [
    ("OpenAI lance GPT-5.5 avec un mode agent", ["ia"], False, ["ia"]),
    ("Google DeepMind's new model solves math olympiad", ["ia"], False, ["ia"]),
    ("Fortinet patches critical FortiOS flaw", ["cyber"], False, ["cyber"]),
    ("Hackers abuse ChatGPT to write malware", ["cyber"], False, ["cyber"]),
    ("How AI is changing security operations centers", ["cyber"], False, ["cyber"]),
    ("OpenAI unveils GPT-6 with a new reasoning mode", ["cyber"], False, ["ia"]),
    ("Les chercheurs découvrent une faille dans les puces Nvidia", ["ia"], False, ["ia"]),
    ("Scaling a coordinated response to critical vulnerabilities", ["ia"], False, ["ia"]),
    ("Mistral AI lève 2 milliards d'euros", BOTH, True, ["ia"]),
    ("AI Act : la Commission publie les lignes directrices", BOTH, True, ["ia"]),
    ("Fuite de données chez Free : 5 millions de clients", BOTH, True, ["cyber"]),
    ("Microsoft Patch Tuesday fixes 3 zero-days", BOTH, True, ["cyber"]),
    ("Prompt injection flaw in Microsoft Copilot lets attackers steal data", BOTH, True, ["cyber"]),
    ("Apple dévoile le nouvel iPhone", BOTH, True, []),
    ("Best laptops of 2026", ["cyber"], True, []),
    ("AI-wielding crooks help themselves to DoorDash user data", ["cyber"], False, ["cyber"]),
    ("8 ways AI agents changed our holiday shopping during Cyber Week", BOTH, True, ["ia"]),
    ("How to use Firefox's new free VPN on your iPhone", BOTH, True, []),
    ("NRG Energy divulgue un vol de données clients", BOTH, True, ["cyber"]),
    ("Nano Banana 3 brings precise creative control to your images", ["ia"], False, ["ia"]),
])
def test_domains(title, src, filtered, expected):
    assert domains_for(title, "", src, filtered) == expected


@pytest.mark.parametrize("title,expected", [
    ("OpenAI lance GPT-5.5", "modeles"),
    ("Google releases Gemini 3 Ultra", "modeles"),
    ("Anthropic raises $10B at $300B valuation", "business"),
    ("EU AI Act enforcement begins", "regulation"),
    ("Researchers show LLMs can be jailbroken with poems", "securite"),
    ("New study: AI benchmark saturation", "recherche"),
    ("How to use Claude Code for refactoring", "usages"),
])
def test_ai_categories(title, expected):
    assert ai_category(title, "") == expected


@pytest.mark.parametrize("title,expected", [
    ("Risky Bulletin: BGP attack hijacks Bitcoin mining", "attaques"),            # « bulletin » seul n'est pas une faille
    ("Splunk - CVE-2026-76535", "failles"),
    ("Le foot pirate prive les Belges du DNS 1.1.1.1", "autres"),                # piratage audiovisuel, pas une attaque
    ("UK Government Unveils National Cyber Action Plan", "reglementation"),       # annonce publique, pas commerciale
    ("De fausses applications Windows prolifèrent sur GitHub", "menaces"),
    ("Nvidia blames ransomware gang's leak on third-party supplier", "attaques"),
    ("VirtualBox Process Hardening on Windows: What's a Single Bit Between Friends?", "autres"),  # « process » n'est pas « procès »
    ("Europol dismantles phishing-as-a-service platform, 12 arrested", "justice"),
])
def test_cyber_main_category(title, expected):
    from classify import classify, main_category
    assert main_category(title, "", classify(title, "")["categories"]) == expected


def test_gold_set_accuracy():
    """Jeu de référence : articles réels relus à la main (plusieurs réponses admises quand le sujet est mixte)."""
    import json
    from classify import classify, main_category
    from sources import SOURCES
    hint = {s["name"]: s.get("hint") for s in SOURCES}
    gold = json.loads((Path(__file__).parent / "data" / "gold_classify.json").read_text())
    ok = 0
    for x in gold["cyber"]:
        cats = classify(x["title"], x["summary"], hint.get(x["source"]))["categories"]
        ok += main_category(x["title"], x["summary"], cats, x["source"] == "CISA KEV", hint.get(x["source"]) in ("alerte", "avis")) in x["ok"]
    assert ok / len(gold["cyber"]) >= 0.9
    ok = sum(ai_category(x["title"], x["summary"], x["source"]) in x["ok"] for x in gold["ia"])
    assert ok / len(gold["ia"]) >= 0.8


def test_policy_frame_wins_over_topic():
    from classify import main_category, classify
    reg = ["UK plans new powers to keep suspected hackers on a tight leash",
           "UK Plans Ransomware Payment Ban and Mandatory Reporting For Firms",
           "Cyberattaques : le Royaume-Uni interdit aux écoles et aux hôpitaux de payer des rançons",
           "US Lawmakers Propose CISA Board to Review Major Cyber Incidents",
           "Le gouvernement veut obliger les entreprises à déclarer les cyberattaques"]
    other = {"French government hit by ransomware attack": "menaces",
             "Canadian government websites targeted by DDoS": "attaques",
             "Ransomware gang plans to leak data": "attaques"}
    for t in reg:
        assert main_category(t, "", classify(t, "")["categories"]) == "reglementation", t
    for t, want in other.items():
        assert main_category(t, "", classify(t, "")["categories"]) == want, t


def test_critical_is_rare():
    from classify import classify
    crit = ["Cisco warns of new Secure Email Gateway zero-day exploited in attacks",
            "New Microsoft Exchange Zero-Day Under Active Attack with No Patch Available",
            "RCE Apache Roller activement exploitée"]
    not_crit = ["Huntress Selected to Help Protect America's Critical Infrastructure",
                "Apache HTTP Server 2.4.72 Fixes Critical Flaw and 13 Additional Vulnerabilities",
                "Recap: Exchange 0-Day, iPhone Exploit Kits, AI-Powered Attacks",
                "Microsoft December Patch Tuesday fixes 1,329 vulnerabilities, including two zero-days",
                "Game Consoles, Smartwatches Lurk on Critical Networks"]
    for t in crit:
        assert classify(t, "")["severity"] == "critique", t
    for t in not_crit:
        assert classify(t, "")["severity"] != "critique", t
    assert classify(not_crit[1], "")["severity"] == "haute"
