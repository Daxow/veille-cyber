"""Classement des articles : veille (cyber ou IA), catégories, gravité et CVE."""
import functools
import re
import unicodedata

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.lower()


# Mots-clés (sans accents, en minuscules), FR + EN.
CATEGORIES = {
    "vulnerabilite": [
        "cve-", "vulnerab", "faille", "patch", "correctif", "mise a jour de securite",
        "security update", "advisory", "bulletin de securite", "security bulletin", "rce", "remote code execution",
        "execution de code", "privilege escalation", "elevation de privilege", "zero-day",
        "0-day", "zero day", "jour zero", "buffer overflow", "sql injection", "command injection", "code injection",
        "injection sql", "injection de code", "injection de commande", "authentication bypass",
        "contournement", "patch tuesday", "flaw", "bug", "exploit", "security hole",
    ],
    "exploitation": [
        "actively exploited", "exploited in the wild", "activement exploit", "exploitee",
        "exploitation active", "under active attack", "known exploited", "zero-day", "0-day",
        "zero day", "jour zero", "proof of concept", "poc ", "exploited", "exploitation of",
        "exploit attempts", "under attack", "in attacks", "exploitee", "exploitees",
    ],
    "incident": [
        "breach", "data leak", "leaked", "fuite", "piratage", "pirates", "hacked", "cyberattaque",
        "cyberattack", "cyber attack", "attaque", "compromis", "compromised", "stolen", "vole",
        "outage", "intrusion", "ransomware attack", "extorsion", "extortion", "incident", "attack", "hits",
        "hit by", "victime", "victim", "ransomed", "rancon",
    ],
    "menace": [
        "ransomware", "rancongiciel", "malware", "logiciel malveillant", "botnet", "phishing",
        "hameconnage", "apt", "threat actor", "groupe de pirates", "campaign", "campagne",
        "trojan", "cheval de troie", "backdoor", "porte derobee", "infostealer", "stealer",
        "spyware", "espion", "ddos", "supply chain", "chaine d'approvisionnement", "lazarus",
        "lockbit", "scattered spider", "wiper", "loader", "c2 ",
    ],
    "defense": [
        "arrest", "arrestation", "interpell", "takedown", "dismantl", "demantel", "seized", "saisi",
        "sanction", "extradit", "charged", "inculpe", "condamne", "sentenced", "disrupt",
        "operation endgame", "europol", "decryptor", "dechiffreur", "free decryption",
        "law enforcement", "police",
    ],
    "reglementation": [
        "nis2", "nis 2", "rgpd", "gdpr", "dora", "cyber resilience act", "ai act", "cnil",
        "regulation", "reglementation", "loi ", "law ", "directive", "amende",
        "fined", "fines", "compliance", "conformite", "anssi", "certification", "secnumcloud", "sec ",
    ],
    "outil": [
        "open source", "open-source", "tool", "outil", "release", "github", "framework",
        "research", "recherche", "chercheur", "researcher", "analysis", "analyse", "report",
        "rapport", "guide", "best practice", "bonne pratique", "recommandation", "cryptograph", "post-quantum",
        "post-quantique", "quantique", "quantum",
    ],
}

POSITIVE = [
    "arrest", "arrestation", "interpell", "takedown", "dismantl", "demantel", "seized", "saisi",
    "sentenced", "condamne", "charged", "inculpe", "extradit", "disrupted", "decryptor",
    "dechiffreur", "free decryption", "operation endgame", "guilty", "plaide coupable",
]

# Annonces commerciales (levées de fonds, produits, webinaires) : rangées à part, gravité info.
MARKET = [
    "raises", "raised", "funding", "levee de fonds", "leve ", "acquires", "acquisition", "rachete",
    "rachat", "launches", "unveils", "introduces", "adds", "debuts", "announces", "partnership",
    "partenariat", "webinar", "webinaire", "lance", "devoile", "nouvelle fonctionnalite",
    "new feature", "new features", "product showcase", "prediction", "predictions", "sponsored", "ipo",
]
SERIOUS = ["exploit", "breach", "fuite", "attack", "attaque", "ransomware", "rancongiciel",
           "vulnerab", "faille", "zero-day", "0-day", "hacked", "pirat", "arrest", "malware"]

PUBLIC = ["government", "gouvernement", "national", "ministry", "ministere", "ministre", "agency", "agence", "cisa",
          "anssi", "ncsc", "europol", "commission", "parliament", "parlement", "regulator", "plan"]

# Gravité « critique » réservée à ce qui impose d'agir tout de suite : une faille exploitée en ce moment, un correctif
# d'urgence, une faille qui se propage seule. Le mot « critique » seul ne suffit pas (infrastructures critiques, note
# CVSS d'un éditeur, critique au sens de reproche) : il donne au mieux « haute ».
EXPLOITED = [
    "actively exploited", "exploited in the wild", "in-the-wild", "under active attack", "under active exploitation",
    "activement exploit", "exploitation active", "exploitee activement", "exploitees activement", "en cours d'exploitation",
    "exploited zero-day", "exploited 0-day", "zero-day exploited", "zero-day under attack", "zero-day exploitee",
    "emergency patch", "emergency update", "emergency fix", "out-of-band", "hors bande", "patch d'urgence",
    "correctif d'urgence", "mise a jour d'urgence", "wormable",
]
ZERO_DAY = ["zero-day", "0-day", "zero day", "jour zero"]
EXPLOIT_VERB = ["exploited", "exploit", "exploits", "exploitee", "exploitees", "exploitent", "exploite", "under attack",
                "in attacks", "attaques", "attacks", "hackers", "pirates"]
DIGEST = ["recap", "roundup", "week in", "weekly", "semaine", "patch tuesday", "bulletin d'actualite", "newsletter",
          "how to", "comment ", "detecting", "detection", "lessons"]
HIGH = [
    "critical flaw", "critical flaws", "critical vulnerab", "critical bug", "critical security", "critical rce",
    "critical-severity", "critical severity", "faille critique", "failles critiques", "vulnerabilite critique",
    "vulnerabilites critiques", "cvss 9", "cvss 10", "cvss score of 9", "cvss score of 10", "9.8", "10.0",
    "remote code execution", "rce", "execution de code a distance", "ransomware", "rancongiciel", "zero-day", "0-day",
    "zero day", "jour zero", "breach", "fuite", "data leak", "high severity", "severite haute",
]


def is_critical(title_n: str) -> bool:
    """Titre qui annonce une exploitation en cours (hors récapitulatifs et articles de méthode)."""
    if contains(title_n, DIGEST):
        return False
    return contains(title_n, EXPLOITED) or (contains(title_n, ZERO_DAY) and contains(title_n, EXPLOIT_VERB))


_PATTERNS: dict[tuple, re.Pattern] = {}


def _pattern(keywords) -> re.Pattern:
    """Mot-clé en début de mot ; les mots courts (<= 4 lettres) et ceux finissant par « $ » doivent être des mots entiers."""
    key = tuple(keywords)
    if key not in _PATTERNS:
        parts = []
        for kw in keywords:
            kw = kw.strip()
            whole = kw.endswith("$")
            kw = kw.rstrip("$")
            suffix = r"(?![a-z0-9])" if whole or (len(kw) <= 4 and kw[-1].isalnum()) else ""
            parts.append(r"(?<![a-z0-9])" + re.escape(kw) + suffix)
        _PATTERNS[key] = re.compile("|".join(parts))
    return _PATTERNS[key]


def contains(text: str, keywords) -> bool:
    return bool(_pattern(keywords).search(text))


def classify(title: str, summary: str, hint: str | None = None) -> dict:
    """Retourne catégories, gravité et CVE d'un article."""
    title_n = normalize(title)
    text = normalize(f"{title} {summary}")
    cves = sorted({c.upper() for c in CVE_RE.findall(f"{title} {summary}")})
    if hint is None and contains(title_n, MARKET) and not contains(title_n, SERIOUS + PUBLIC) and not cves:
        return {"categories": ["marche"], "severity": "info", "cves": []}
    cats = [c for c, kws in CATEGORIES.items() if contains(text, kws)]
    # le titre l'emporte pour l'ordre (catégorie principale en premier)
    cats.sort(key=lambda c: 0 if contains(title_n, CATEGORIES[c]) else 1)
    if hint in ("alerte", "avis") and "vulnerabilite" not in cats:
        cats.insert(0, "vulnerabilite")
    if not cats:
        cats = ["actualite"]

    positive = contains(title_n, POSITIVE)
    if positive and "defense" not in cats:
        cats.append("defense")

    if hint == "alerte" or is_critical(title_n):
        severity = "critique"
    elif contains(text, EXPLOITED) or contains(title_n, HIGH):
        severity = "haute"
    elif contains(text, HIGH) or "vulnerabilite" in cats or "incident" in cats:
        severity = "moyenne"
    else:
        severity = "info"
    if positive and severity in ("critique", "haute") and "exploitation" not in cats:
        severity = "moyenne"

    return {"categories": cats, "severity": severity, "cves": cves}


# ====================================================================== catégorie principale (une seule)
# Chaque catégorie a des mots-clés pondérés : 2 = signal net, 1 = indice. Le titre compte trois fois plus que le
# résumé ; la catégorie au score le plus haut l'emporte (à égalité, l'ordre de la liste départage).
# Moins fragile qu'un « premier mot-clé trouvé » : un mot ambigu isolé ne suffit plus à décider.

def _w(strong, weak=()):
    return [(k, 2) for k in strong] + [(k, 1) for k in weak]


CYBER_MAIN = [
    ("failles", _w(
        ["cve-", "vulnerab", "faille", "zero-day", "0-day", "zero day", "jour zero", "patch tuesday", "security update",
         "mise a jour de securite", "mises a jour de securite", "correctif", "patches", "patched", "rce", "remote code execution",
         "execution de code", "execution de code arbitraire", "privilege escalation", "elevation de privilege",
         "buffer overflow", "sql injection", "command injection", "code injection", "injection sql", "injection de code",
         "authentication bypass", "actively exploited", "activement exploit", "exploited", "exploit", "flaw", "flaws",
         "advisory", "bulletin de securite", "security bulletin", "kev"],
        ["patch", "bug", "bugs", "fixes", "corrige", "update now"])),
    ("attaques", _w(
        ["breach", "breached", "data leak", "leak", "leaks", "leaked", "fuite", "piratage", "pirates", "hacked", "cyberattaque",
         "cyberattack", "cyber attack", "cyber incident", "compromis", "compromised", "stolen", "vol de donnees", "volees",
         "intrusion", "ddos", "extorsion", "extortion", "victime", "victim", "exposed", "a expose", "hijack", "revendiqu", "claims attack",
         "hacks"],
        ["attack", "attacks", "attaque", "attaques", "incident", "outage", "panne", "hack"])),
    ("justice", _w(
        ["arrest", "arrested", "arrestation", "interpell", "takedown", "dismantl", "demantel", "seized", "saisi", "saisie",
         "sentenced", "condamne", "charged", "inculpe", "extradit", "guilty", "plaide coupable", "operation endgame",
         "law enforcement", "forces de l'ordre", "prison", "indicted"],
        ["lawsuit", "proces$", "court$", "tribunal"]) + [(k, 0.5) for k in ("europol", "police", "fbi", "doj", "justice")]),
    ("menaces", _w(
        ["ransomware", "rancongiciel", "malware", "logiciel malveillant", "botnet", "phishing", "hameconnage", "apt",
         "threat actor", "groupe de pirates", "trojan", "cheval de troie", "backdoor", "porte derobee", "infostealer",
         "stealer", "spyware", "logiciel espion", "wiper", "loader", "worm", "scam", "scams", "arnaque", "escroquer",
         "escroquerie", "fraud", "fraude", "fake", "faux", "fausse", "fausses", "malicious", "malveillant", "clickfix",
         "lockbit", "lazarus", "scattered spider", "dark web", "supply chain attack", "espionnage", "espionage"],
        ["campaign", "campagne", "threat", "threats", "menace", "menaces", "rat", "hackers", "warns"])),
    ("reglementation", _w(
        ["nis2", "nis 2", "rgpd", "gdpr", "dora", "cyber resilience act", "ai act", "regulation", "reglementation",
         "regulator", "regulateur", "watchdog", "information commissioner", "ico", "ofcom", "ftc", "fcc", "legislation",
         "directive", "amende", "fined", "compliance", "conformite", "certification", "secnumcloud", "bod",
         "national cyber", "action plan", "plan national", "strategie nationale", "national strategy", "parliament",
         "parlement", "senate", "senat", "congress", "testimony", "mise en demeure", "met en demeure", "appel a projets",
         "crackdown", "loi", "law", "laws"],
        ["cnil", "anssi", "government", "gouvernement", "ministre", "minister", "policy", "ban", "interdi", "sanction",
         "commission", "public"])),
    ("recherche", _w(
        ["research", "recherche", "chercheur", "chercheurs", "researcher", "researchers", "analysis", "analyse", "study",
         "etude", "survey", "detection", "threat hunting", "hunting", "tradecraft", "reverse engineering", "fuzzing",
         "deep dive", "mitre", "att&ck", "guide", "best practice", "bonnes pratiques",
         "recommandation", "cryptograph", "chiffrement", "encryption", "post-quantum", "post-quantique", "quantum",
         "quantique", "threat intelligence", "renseignement", "opencti", "testing"],
        ["report", "rapport", "tool", "outil", "framework", "open source", "open-source", "finds", "found", "github", "release", "dataset", "insights"])),
]

# Textes neutralisés avant le calcul : expressions trompeuses pour les mots-clés ci-dessus.
_NEUTRAL = [("exploitable", " "), ("law enforcement", "forces de l'ordre"), ("attack surface", " "),
            ("attack protection", " "), ("foot pirate", " "), ("sites pirates", " "), ("streaming pirate", " "),
            ("copies pirates", " "), ("copie pirate", " "), ("datasette", " ")]


def _neutral(text: str) -> str:
    for a, b in _NEUTRAL:
        text = text.replace(a, b)
    return text


@functools.lru_cache(maxsize=None)
def _kw_pattern(kw: str) -> re.Pattern:
    return _pattern([kw])


def _score(text: str, weighted) -> float:
    """Somme des poids des mots-clés présents ; un mot déjà compté via un mot-clé plus long ne compte pas deux fois
    (« researchers » ne vaut pas aussi « research »)."""
    total, spans = 0, []
    for kw, w in sorted(weighted, key=lambda x: -len(x[0])):
        m = _kw_pattern(kw).search(text)
        if m and not any(a <= m.start() < b for a, b in spans):
            spans.append(m.span())
            total += w
    return total


def _best(title: str, summary: str, table, extra=None, threshold=2) -> str:
    t, s = _neutral(normalize(title)), _neutral(normalize(summary))
    scores = {k: 3 * _score(t, kws) + _score(s, kws) for k, kws in table}
    for k, v in (extra or {}).items():
        scores[k] = scores.get(k, 0) + v
    order = [k for k, _ in table]
    best = max(order, key=lambda k: (scores[k], -order.index(k)))
    return best if scores[best] >= threshold else "autres"


# Cadre « politique publique » : un acteur public qui légifère, interdit, impose ou lance un plan. Ce cadre l'emporte
# sur le sujet traité (« le Royaume-Uni veut interdire le paiement des rançons » relève de la réglementation, pas des
# menaces), car c'est l'action publique qui fait l'information.
_ACTOR = (r"(?:uk|u\.?s\.?|usa|us|eu|ue|europe|european|l'europe|france|l'etat|etat|royaume-uni|etats-unis|"
          r"allemagne|germany|italie|italy|espagne|spain|belgique|belgium|suisse|switzerland|canada|australia|australie|"
          r"japan|japon|india|inde|china|chine|new york|california|californie|texas|singapore|singapour|"
          r"governments?|gouvernements?|ministry|ministere|ministres?|ministers?|white house|maison blanche|"
          r"administration|trump|lawmakers|legislators|senators?|senateurs?|deputes|parlement|parliament|congress|"
          r"senate|senat|regulators?|regulateurs?|commission|bruxelles|brussels|states|cisa|anssi|ncsc|cnil|enisa|"
          r"fcc|ftc|sec|ico|ofcom|institute|agency|agence|authorities|autorites|attorneys? general)")
_POLICY_VERB = (r"(?:plans? (?:to|new|an?|tougher|stricter)|planning to|propos\w*|introduc\w*|bans?|banning|to ban|mandat\w*|requires?|requiring|"
                r"adopts?|adopted|pass(?:es|ed)?|approv\w*|votes?|voted|moves? to|seeks? to|wants? to|consider\w*|"
                r"weighs?|drafts?|orders?|fines?|fined|restrict\w*|veut|voudrait|prevoit|envisage\w*|interdi\w*|"
                r"impos\w*|adopte\w*|renonce\w*|durcit|encadre\w*|oblige\w*|"
                r"(?:launch\w*|unveil\w*|announc\w*|publish\w*|lance\w*|devoile\w*|annonce\w*|publie\w*)"
                r"(?: \S+){0,4} (?:plan|strateg\w*|rules?|regles?|law|loi|framework|cadre|directive|guidelines?|"
                r"guardrails?|policy|politique|reglement\w*))")
_POLICY_FRAME = re.compile(rf"\b{_ACTOR}\b(?:\W+\S+){{0,4}}?\W+{_POLICY_VERB}\b")
# Instruments juridiques : suffisent seuls dans le titre.
_LEGAL = re.compile(r"\b(?:new powers|nouveaux pouvoirs|statutory|mandatory (?:reporting|disclosure)|"
                    r"projet de loi|proposition de loi|decret|executive order|bill\b|payment ban|ban on|"
                    r"(?:cybersecurity|cyber security|cyber resilience|misuse|privacy|data protection|ai|"
                    r"online safety|digital services|digital markets|data|security|services) act\b)")
# Un titre de victime (« le gouvernement X piraté ») n'est pas une décision politique.
_VICTIM = re.compile(r"\b(?:hit by|victime|victim|hacked|pirate|breach|compromised|compromis|exposed|vise|targeted|"
                     r"targeting|offline|outage|panne|warns?|alerte)\b")


def policy_bonus(title: str) -> int:
    t = normalize(title).replace("\u2019", "'")
    if _LEGAL.search(t):
        return 8
    if _POLICY_FRAME.search(t) and not _VICTIM.search(t):
        return 8
    return 0


def main_category(title: str, summary: str, categories: list[str], kev: bool = False, advisory: bool = False) -> str:
    """failles, attaques, menaces, justice, reglementation, recherche, marche ou autres."""
    if categories[:1] == ["marche"]:
        return "marche"
    if kev or advisory:
        return "failles"
    if contains(normalize(title), POSITIVE):
        return "justice"
    return _best(title, summary, CYBER_MAIN, {"reglementation": policy_bonus(title)})


# ====================================================================== domaines : cyber / IA
# Signaux forts : un seul suffit dans le titre pour rattacher l'article au domaine.
CYBER_STRONG = [
    "cve-", "vulnerab", "faille", "zero-day", "0-day", "zero day", "exploit", "ransomware", "rancongiciel",
    "malware", "logiciel malveillant", "phishing", "hameconnage", "breach", "data leak", "fuite de donnees",
    "fuite", "hack", "pirat", "cyberattaque", "cyberattack", "cyber attack", "cybersecur", "cybercrim",
    "cyber", "backdoor", "porte derobee", "botnet", "ddos", "infostealer", "stealer", "spyware", "logiciel espion",
    "trojan", "cheval de troie", "apt", "threat actor", "patch tuesday", "security update", "mise a jour de securite",
    "cert-fr", "anssi", "cisa", "ncsc", "europol", "extortion", "extorsion", "intrusion", "compromis", "compromised",
    "supply chain attack", "credential", "identifiants", "mot de passe", "password", "authentication bypass",
    "rce", "remote code execution", "privilege escalation", "elevation de privilege", "wiper", "scam", "arnaque",
    "fraude", "fraud", "sextorsion", "deepfake scam", "jailbreak", "prompt injection", "injection de prompt",
    "data poisoning", "empoisonnement", "securite informatique", "security flaw", "security researchers",
    "chercheurs en securite", "vol de donnees", "data theft", "donnees volees", "stolen data", "crooks",
    "cybercriminel", "encryption", "chiffrement", "zero trust", "zero-trust", "reverse engineering", "retro-ingenierie", "lockbit", "lazarus", "scattered spider", "clickfix",
]
CYBER_WEAK = ["campaign", "campagne", "security", "securite", "attack", "attaque", "threat", "menace", "patch", "correctif", "leak",
              "privacy", "confidentialite", "surveillance", "espionnage", "espionage", "rgpd", "gdpr", "cnil"]

AI_STRONG = [
    "intelligence artificielle", "artificial intelligence", "ia generative", "generative ai", "genai",
    "llm", "llms", "large language model", "grand modele de langage", "modele de langage", "language model",
    "chatgpt", "openai", "gpt-", "gpt", "anthropic", "claude", "gemini", "deepmind", "mistral ai", "mistral",
    "llama", "meta ai", "copilot", "hugging face", "huggingface", "grok", "xai", "perplexity", "midjourney",
    "stable diffusion", "sora", "deepseek", "qwen", "kimi", "machine learning", "apprentissage automatique",
    "deep learning", "apprentissage profond", "neural network", "reseau de neurones", "reseaux de neurones",
    "agent ia", "agents ia", "ai agent", "ai agents", "agentic", "agentique", "chatbot", "agi",
    "ai act", "reglement sur l'ia", "transformer model", "diffusion model", "multimodal", "fine-tuning",
    "inference", "nvidia h100", "gpu", "foundation model", "modele de fondation", "ai model", "ai models",
    "modele d'ia", "modeles d'ia", "ai-powered", "ai-driven", "ai-generated", "genere par ia", "generee par ia",
    "computer vision", "vision par ordinateur", "robotique", "robotics", "humanoid", "humanoide", "rag",
]
AI_SHORT = ["ai", "ia"]  # mots isolés, comptés comme signal fort seulement en mot entier


def _hits(text: str, kws) -> int:
    return sum(1 for k in kws if contains(text, [k]))


NOISE = ["cyber week", "cyber monday", "cybermonday", "black friday"]


def _strip_noise(text: str) -> str:
    for n in NOISE:
        text = text.replace(n, " ")
    return text


def domain_scores(title: str, summary: str) -> tuple[float, float]:
    """Score cyber et score IA (le titre compte trois fois plus que le résumé)."""
    t, s = (_strip_noise(normalize(x)) for x in (title, summary))
    cyber = 3 * _hits(t, CYBER_STRONG) + _hits(s, CYBER_STRONG) + 1 * _hits(t, CYBER_WEAK) + 0.3 * _hits(s, CYBER_WEAK)
    ai = 3 * _hits(t, AI_STRONG) + _hits(s, AI_STRONG) + 2.5 * _hits(t, AI_SHORT) + 0.6 * _hits(s, AI_SHORT)
    return cyber, ai


def domains_for(title: str, summary: str, source_domains: list[str], filtered: bool) -> list[str]:
    """Veille d'un article : ['cyber'] ou ['ia'] (une seule, pour que les deux veilles restent bien séparées),
    ou [] si une source généraliste publie un article hors sujet.

    - Source spécialisée : l'article reste dans sa veille, sauf s'il relève clairement de l'autre et pas du tout
      de la sienne (une annonce de modèle sans aucun angle sécurité publiée par un média cyber).
      Un média ou un laboratoire IA reste toujours en IA, y compris quand il parle de sécurité.
    - Source généraliste ou filtrée : la veille se décide sur le titre, puis sur les scores.
    """
    cyber, ai = domain_scores(title, summary)
    t = _strip_noise(normalize(title))
    cyber_title = contains(t, CYBER_STRONG)
    ai_title = contains(t, AI_STRONG) or contains(t, AI_SHORT)
    if len(source_domains) == 1 and not filtered:
        own = source_domains[0]
        if own == "cyber" and ai_title and ai >= 2.5 and cyber == 0:
            return ["ia"]
        return [own]
    c = "cyber" in source_domains and (cyber_title or cyber >= 3)
    a = "ia" in source_domains and (ai_title or ai >= 3)
    if c and a:
        if cyber_title != ai_title:
            return ["cyber"] if cyber_title else ["ia"]
        return ["cyber"] if cyber >= ai else ["ia"]
    if c:
        return ["cyber"]
    if a:
        return ["ia"]
    return []


# ====================================================================== catégories IA
# Noms de modèles suivis d'un numéro de version (« GPT-5.5 », « Gemini 4 », « Llama 5 »…) : annonce de modèle.
MODEL_NAME = re.compile(r"(?<![a-z0-9])(gpt|o\d|gemini|gemma|claude|opus|sonnet|haiku|llama|mistral|magistral|devstral|"
                        r"qwen|grok|deepseek|olmo|phi|sora|veo|imagen|flux|codex|kimi|glm|nova|fable|granite)[- ]?\d")

AI_MAIN = [
    ("securite", _w(
        ["jailbreak", "jailbroken", "prompt injection", "injection de prompt", "deepfake", "hallucination", "safety",
         "alignment", "misuse", "detournement", "red team", "malicious", "malveillant", "poisoning", "empoisonnement",
         "vulnerab", "faille", "flaw", "flaws", "cyberattaque", "attack", "attaque", "hack", "pirat", "fraud", "fraude",
         "arnaque", "scam", "cyber", "security", "securite", "cryptograph", "chiffrement", "encryption", "pen testing",
         "pentest", "penetration", "securing", "desobeissant", "authenticity", "authenticite", "watermark", "filigrane"],
        ["risk", "risks", "risque", "risques", "controle", "detection", "secure", "trust", "confiance"])),
    ("modeles", _w(
        ["introducing", "new model", "nouveau modele", "nouveaux modeles", "launches", "launch", "lance", "unveils",
         "devoile", "releases", "released", "now available", "disponible", "open-weight", "open weight", "poids ouverts",
         "beta", "rolls out", "deploie", "preview", "nouvelle version", "new version"],
        ["update", "mise a jour", "adds", "ajoute", "fonctionnalite", "fonctionnalites", "feature", "features", "model",
         "modele", "app", "application", "nouvel", "nouveau", "nouvelle", "new", "arrive", "debarque", "version",
         "chatgpt", "gemini", "claude", "copilot", "grok", "llama", "sora", "codex", "perplexity", "le chat"])),
    ("recherche", _w(
        ["research", "researchers", "chercheurs", "paper", "study", "etude", "benchmark", "arxiv", "dataset",
         "scientists", "scientifiques", "university", "universite", "laboratoire", "experiment", "unlearn",
         "interpretab", "neural", "neurones", "alphafold", "protein", "proteine", "biolog", "physics", "physique",
         "mathemat", "theorem", "stress testing", "evaluation", "evaluations", "training", "entrainement"],
        ["recherche", "science", "scientifique", "modeles", "models", "weights", "poids"])),
    ("regulation", _w(
        ["ai act", "reglement", "regulation", "regulator", "regulat", "legislation", "legiferer", "lawmakers", "loi",
         "lawsuit", "proces$", "plainte", "tribunal", "court$", "copyright", "droit d'auteur", "cnil", "rgpd", "gdpr",
         "gouvernement", "government", "ministre", "minister", "ministere", "senate", "senat", "congress",
         "commission europeenne", "european commission", "ftc", "fca", "antitrust", "amende", "fined", "ethique",
         "ethics", "emploi", "jobs", "workers", "travailleurs", "election", "privacy", "vie privee", "confidentialite",
         "water", "eau", "electricity", "electricite", "energy", "energie", "consommation", "environnement",
         "environment", "environnemental", "pollution", "cop31", "armee", "armees", "militaire", "military", "guerre",
         "geopoliti", "souverainete", "sovereign", "cia", "surveillance", "human rights", "droits humains", "societe",
         "society", "desinformation", "disinformation", "fake news", "governance", "gouvernance", "etiquet", "tueurs",
         "macron", "trump", "president", "interdi", "ban", "sanction", "controle humain", "midterm", "midterms"],
        ["politique", "politiques", "policy", "public", "publique", "law"])),
    ("business", _w(
        ["raises", "raised", "funding", "levee de fonds", "valuation", "valorisation", "milliard", "milliards", "billion",
         "acquires", "acquisition", "rachete", "rachat", "partnership", "partenariat", "ipo", "nasdaq", "bourse", "stock",
         "shares", "revenue", "chiffre d'affaires", "layoffs", "licenciement", "data center", "data centers",
         "datacenter", "datacenters", "centre de donnees", "centres de donnees", "chips", "puces", "startup", "start-up",
         "ceo", "pdg", "salaire", "salary", "conseil d'administration", "investit", "invests", "investissement",
         "investissements", "investment", "investing", "investir", "payroll", "payrolls", "cofondateur", "cofondateurs",
         "co-founder", "fondateur", "rentable", "profit"],
        ["market", "marche", "deal", "contrat", "jensen huang", "nvidia", "entreprise", "strategie", "strategy"])),
    ("usages", _w(
        ["how to", "comment utiliser", "tutorial", "tutoriel", "guide", "astuce", "astuces", "tips", "use case",
         "cas d'usage", "adopt", "adopte", "utilise", "uses", "using", "with codex", "with chatgpt", "with claude",
         "rethink", "rethinks", "rethinking", "transforme", "workflow", "workflows", "productivity", "productivite",
         "education", "enseignant", "enseignants", "eleves", "etudiants", "students", "ecole", "sante", "health",
         "hopital", "urgence", "urgences", "medecin", "coding", "developpeur", "developpeurs", "developer",
         "developers", "marketing", "ventes", "sales", "automatisation", "automation", "quotidien", "build", "builds",
         "access", "public servants", "agents publics"],
        ["assistant", "agent", "agents", "entreprises", "clients", "customer", "customers", "teams", "equipes"])),
]

# Sources dont la ligne éditoriale oriente la catégorie (bonus ajouté au score).
AI_SOURCE_BIAS = {
    "Google Research": {"recherche": 6}, "BAIR (Berkeley)": {"recherche": 6}, "MIT News IA": {"recherche": 6},
    "Microsoft Research": {"recherche": 6}, "Apple Machine Learning": {"recherche": 6},
    "Anthropic Research": {"recherche": 2}, "Google DeepMind": {"recherche": 2}, "The Conversation IA": {"regulation": 1},
}


def ai_category(title: str, summary: str, source: str | None = None) -> str:
    """modeles, recherche, business, regulation, securite, usages ou autres."""
    extra = dict(AI_SOURCE_BIAS.get(source or "", {}))
    if MODEL_NAME.search(normalize(title)):
        extra["modeles"] = extra.get("modeles", 0) + 4
    extra["regulation"] = extra.get("regulation", 0) + policy_bonus(title)
    return _best(title, summary, AI_MAIN, extra, threshold=3)
