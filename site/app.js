"use strict";
{
// Deux veilles, même mise en page : chaque domaine a ses catégories, ses chiffres clés et son 2e panneau
const DOMAINS = {
  cyber: {
    name: "Veille Cyber", short: "Cyber",
    cats: [
      ["failles", "Failles"], ["attaques", "Attaques et fuites"], ["menaces", "Menaces"],
      ["justice", "Enquêtes et justice"], ["reglementation", "Réglementation"], ["recherche", "Recherche"], ["autres", "Autres"],
    ],
  },
  ia: {
    name: "Veille IA", short: "IA",
    cats: [
      ["modeles", "Modèles et produits"], ["recherche", "Recherche"], ["business", "Entreprises et marché"],
      ["regulation", "Réglementation et société"], ["securite", "Sécurité de l'IA"], ["usages", "Usages et outils"], ["autres", "Autres"],
    ],
  },
};
const VIEW_TITLE = { une: "À la une", tout: "Tout le fil", favoris: "Favoris" };
const SEV = { critique: 3, haute: 2, moyenne: 1, info: 0 };

const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem("vc:" + k)) ?? d; } catch { return d; } },
  set(k, v) { localStorage.setItem("vc:" + k, JSON.stringify(v)); },
};
const hashDomain = () => (location.hash === "#ia" ? "ia" : location.hash === "#cyber" ? "cyber" : null);
// Remise à zéro ponctuelle de l'état « lu » : augmenter READ_RESET remet tous les articles en non lu, une seule fois par appareil.
const READ_RESET = 1;
if (store.get("readReset", 0) < READ_RESET) { store.set("read", []); store.set("readReset", READ_RESET); }
const state = {
  domain: hashDomain() || store.get("domain", "cyber"),
  all: [], items: [], generated: null,
  view: ["une", "tout", "favoris"].includes(store.get("view")) ? store.get("view") : "une",
  cat: null,
  read: new Set(store.get("read", [])),
  favs: store.get("favs", {}),
  prevVisit: store.get("lastVisit", null),
  open: new Set(),
};
const $ = (s) => document.querySelector(s);
// Aucun emoji ni pictogramme à l'écran, quelle que soit la source (choix de DA).
const EMOJI = /(?![©®™])[\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\u{1F3FB}-\u{1F3FF}\uFE0F\u200D\u20E3]/gu;
const noEmoji = (s) => String(s ?? "").replace(EMOJI, " ").replace(/\s{2,}/g, " ").trim();
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => (/^https?:\/\//i.test(u) ? u : "#");
const ext = 'target="_blank" rel="noopener"';
const toTop = () => scrollTo({ top: 0, behavior: "instant" });
const plural = (n, one, many) => `${n} ${n > 1 ? many : one}`;

// ------------------------------------------------------------------ préférences
const FILTER_IDS = ["sev", "lang", "trusted", "period", "hideRead"];
function loadFilters() {
  const f = store.get("filters", {});
  for (const id of FILTER_IDS) {
    if (f[id] === undefined) continue;
    const el = document.getElementById(id);
    if (el.type === "checkbox") el.checked = f[id]; else el.value = f[id];
  }
}
function saveFilters() {
  const f = {};
  for (const id of FILTER_IDS) { const el = document.getElementById(id); f[id] = el.type === "checkbox" ? el.checked : el.value; }
  store.set("filters", f);
}

// ------------------------------------------------------------------ données
async function load() {
  try {
    const data = await (await fetch("data/items.json", { cache: "no-cache" })).json();
    state.all = data.items.map((i) => ({ ...i, title: noEmoji(i.title), summary: noEmoji(i.summary) }));
    state.generated = data.generated;
  } catch (e) {
    $("#list").innerHTML = `<p class="empty">Impossible de charger les données (${esc(e.message)}).</p>`;
    for (const id of ["cats", "kpis", "dist", "brief", "kev", "summaryLine", "updated", "listCount"]) document.getElementById(id).innerHTML = "";
    return;
  }
  applyDomain();
  const ids = new Set(state.all.map((i) => i.id));
  state.read = new Set([...state.read].filter((id) => ids.has(id)));
  store.set("read", [...state.read]);
  store.set("lastVisit", new Date().toISOString().replace(/\.\d+Z$/, "Z"));
  render();
  $("#list").removeAttribute("aria-busy");
  for (const id of ["cats", "kpis", "dist", "list", "brief", "kev", "summaryLine", "updated", "listCount"]) {
    const el = document.getElementById(id);
    el.classList.add("reveal");
    el.addEventListener("animationend", () => el.classList.remove("reveal"), { once: true });
  }
}

const domainsOf = (it) => it.domains || ["cyber"];
const cyberCat = (it) => it.cat || "autres";
const catOf = (it) => (state.domain === "ia" ? it.cat_ia || "autres" : cyberCat(it));
const D = () => DOMAINS[state.domain];
const CAT_LABEL = () => Object.fromEntries(D().cats);
function applyDomain() {
  state.items = state.all.filter((i) => domainsOf(i).includes(state.domain) && catOf(i) !== "marche");
  state.cat = store.get("cat_" + state.domain, null);
  document.title = D().name;
  document.body.dataset.domain = state.domain;
  document.querySelectorAll(".switch button").forEach((b) => b.classList.toggle("active", b.dataset.domain === state.domain));
  $("#q").placeholder = state.domain === "ia" ? "Rechercher un modèle, une entreprise, un sujet…" : "Rechercher un produit, une CVE, un groupe…";
}
function setDomain(d) {
  if (d === state.domain) return;
  state.domain = d; store.set("domain", d);
  history.replaceState(null, "", "#" + d);
  state.open.clear();
  applyDomain(); closeNav(); render(); toTop();
}
const isNew = (it) => state.prevVisit && it.first_seen > state.prevVisit && !state.read.has(it.id);
const isExploited = (it) => it.kev || (cyberCat(it) === "failles" && it.categories.includes("exploitation"));
const isOfficial = (it) => it.official;
const hours = (iso) => (Date.now() - Date.parse(iso)) / 36e5;
const within = (a, b) => (it) => { const h = hours(it.published); return h >= a && h < b; };
const sevOf = (it) => (state.domain === "cyber" ? SEV[it.severity] : Math.min(SEV[it.severity], 1));
const score = (it) => sevOf(it) * 3 + it.reliability * 2 + Math.min(it.sources.length, 4) * 1.5
  + (state.domain === "cyber" && it.kev ? 3 : 0) + (state.domain === "ia" && isOfficial(it) ? 2 : 0)
  - hours(it.published) / 10;

function base() {
  const q = $("#q").value.trim().toLowerCase();
  const minSev = +$("#sev").value, lang = $("#lang").value, minRel = $("#trusted").checked ? 4 : 1;
  const maxH = +$("#period").value * 24, hideRead = $("#hideRead").checked;
  const src = state.view === "favoris" ? Object.values(state.favs) : state.items;
  return src.filter((it) => {
    if (state.view !== "favoris") {
      if (hours(it.published) > maxH) return false;
      if (hideRead && state.read.has(it.id)) return false;
    }
    if (state.view === "favoris" && !domainsOf(it).includes(state.domain)) return false;
    if (sevOf(it) < minSev || it.reliability < minRel) return false;
    if (lang && !it.sources.some((s) => s.lang === lang)) return false;
    if (q) {
      const hay = `${it.title} ${it.summary} ${it.cves.join(" ")} ${it.sources.map((s) => s.name).join(" ")}`.toLowerCase();
      if (!q.split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    return true;
  });
}
function listItems(all) {
  let list = all;
  if (state.cat) list = list.filter((it) => catOf(it) === state.cat);
  if (state.view === "une") {
    list = list.filter((it) => catOf(it) !== "autres" && (state.domain === "ia" || sevOf(it) >= 1 || it.reliability >= 4 || it.sources.length > 1));
    return list.sort((a, b) => score(b) - score(a)).slice(0, 50);
  }
  return list.sort((a, b) => (a.published < b.published ? 1 : -1));
}

// ------------------------------------------------------------------ formats
function timeAgo(iso) {
  const m = Math.round((Date.now() - Date.parse(iso)) / 6e4);
  if (m < 60) return `il y a ${Math.max(m, 1)} min`;
  if (m < 1440) return `il y a ${Math.round(m / 60)} h`;
  return new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "short" });
}
function dayLabel(iso) {
  const d = new Date(iso), t = new Date();
  const diff = Math.round((new Date(t.toDateString()) - new Date(d.toDateString())) / 864e5);
  if (diff === 0) return "Aujourd'hui";
  if (diff === 1) return "Hier";
  return d.toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" });
}

// ------------------------------------------------------------------ date et horloge
let shownDay = "";
function tick() {
  const now = new Date();
  const day = now.toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" });
  if (day !== shownDay) {
    shownDay = day;
    $("#today").innerHTML = `${esc(day.charAt(0).toUpperCase() + day.slice(1))} <span class="year">${now.getFullYear()}</span>`;
  }
  $("#clock").textContent = now.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
}
setInterval(tick, 1000);

// ------------------------------------------------------------------ vue d'ensemble
function renderOverview() {
  tick();
  const day = state.items.filter(within(0, 24)), prev = state.items.filter(within(24, 48));
  // 4 repères transverses (les catégories sont déjà dans la répartition à droite) : ce qu'il reste à lire, puis l'essentiel du jour
  const unread = (i) => !state.read.has(i.id), major = (i) => i.sources.length >= 2;
  const cves = (list) => new Set(list.flatMap((i) => i.cves)).size;
  const metrics = state.domain === "cyber" ? [
    ["Non lues", unread, { view: "tout", hideRead: true }, "", "sur 24 h"],
    ["Failles exploitées", isExploited, { view: "tout", cat: "failles", sev: "3" }, ""],
    ["Sujets majeurs", major, { view: "une" }, "", "repris par plusieurs sources"],
    ["CVE citées", null, { view: "tout", q: "CVE-" }, "", "identifiants distincts", cves],
  ] : [
    ["Non lues", unread, { view: "tout", hideRead: true }, "", "sur 24 h"],
    ["Annonces officielles", isOfficial, { view: "tout", trusted: true }, ""],
    ["Sujets majeurs", major, { view: "une" }, "", "repris par plusieurs sources"],
    ["Modèles et produits", (i) => catOf(i) === "modeles", { view: "tout", cat: "modeles" }, ""],
  ];
  $("#kpis").innerHTML = metrics.map(([label, f, , , note, count], k) => {
    const n = (list) => (count ? count(list) : list.filter(f).length);
    const v = n(day), diff = v - n(prev);
    const d = note || (diff === 0 ? "comme hier" : `${diff > 0 ? "+" : "−"}${Math.abs(diff)} depuis hier`);
    return `<button class="kpi" data-k="${k}"><span class="v">${v}</span><span class="l">${label}</span><span class="d">${d}</span></button>`;
  }).join("");
  $("#kpis").querySelectorAll(".kpi").forEach((b) => b.onclick = () => {
    const act = metrics[+b.dataset.k][2];
    $("#period").value = "1"; $("#sev").value = act.sev || "0";
    $("#trusted").checked = !!act.trusted; $("#hideRead").checked = !!act.hideRead;
    $("#q").value = act.q || "";
    state.cat = act.cat || null; store.set("cat_" + state.domain, state.cat);
    saveFilters(); setView(act.view || "tout");
  });

  let lead = `<b>${plural(day.length, "actualité", "actualités")}</b> ces dernières 24 heures`;
  if (state.domain === "cyber") {
    const exp = day.filter(isExploited).length;
    lead += exp ? `, dont <b>${plural(exp, "faille activement exploitée", "failles activement exploitées")}</b>.` : ".";
  } else {
    const off = day.filter(isOfficial).length;
    lead += off ? `, dont <b>${plural(off, "annonce officielle", "annonces officielles")}</b> des laboratoires.` : ".";
  }

  $("#summaryLine").innerHTML = lead;
  if (state.generated) $("#updated").textContent = `Mise à jour ${timeAgo(state.generated)}`;

  // répartition par catégorie
  const counts = D().cats.map(([k, label]) => [k, label, day.filter((i) => catOf(i) === k).length]);
  const max = Math.max(1, ...counts.map((c) => c[2]));
  $("#dist").innerHTML = `<h3>Répartition sur 24 heures</h3>` + counts.map(([k, label, n]) =>
    `<button class="drow cat-${k} ${state.cat === k ? "active" : ""}" data-cat="${k}"><span>${label}</span><span class="track"><span class="fill" style="width:${(n / max) * 100}%"></span></span><span class="num">${n}</span></button>`).join("");
}

// ------------------------------------------------------------------ menu latéral
function renderSide(all) {
  const active = [$("#period").value !== "7", $("#sev").value !== "0", $("#lang").value, $("#trusted").checked, $("#hideRead").checked].filter(Boolean).length;
  $("#filtersOn").textContent = active ? `${active} actif${active > 1 ? "s" : ""}` : "";
  document.querySelectorAll("#views button").forEach((b) => b.classList.toggle("active", b.dataset.view === state.view));
  $("#favCount").textContent = Object.keys(state.favs).length || "";
  $("#cats").innerHTML = `<h2><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12.6V4.5A1.5 1.5 0 0 1 4.5 3h8.1a1.5 1.5 0 0 1 1 .4l7 7a1.5 1.5 0 0 1 0 2.2l-8.1 8a1.5 1.5 0 0 1-2.2 0l-7-7a1.5 1.5 0 0 1-.3-1z"/><path d="M8 8h.01" stroke-width="2.8"/></svg>Catégories</h2>` + D().cats.map(([k, label]) => {
    const n = all.filter((it) => catOf(it) === k).length;
    return `<button data-cat="${k}" class="cat-${k} ${state.cat === k ? "active" : ""}"><span class="dot"></span>${label}<span class="n">${n || ""}</span></button>`;
  }).join("");
  $("#mcats").innerHTML = `<button data-cat="" class="${state.cat ? "" : "active"}">Toutes</button>` + D().cats.map(([k, label]) =>
    `<button data-cat="${k}" class="${state.cat === k ? "active" : ""}">${label}</button>`).join("");
}

// ------------------------------------------------------------------ colonne de droite : ce que le fil ne montre pas
const ENTITIES = {
  cyber: {
    vendors: ["Microsoft", "Windows", "Exchange", "Google", "Chrome", "Apple", "Android", "Linux", "Cisco", "Fortinet", "Palo Alto",
      "Ivanti", "VMware", "Citrix", "F5", "SAP", "Oracle", "Adobe", "Atlassian", "GitLab", "WordPress", "Juniper", "SonicWall",
      "Zimbra", "Mozilla", "Firefox", "Samsung", "Qualcomm", "Siemens", "Schneider", "Dell", "IBM", "Veeam", "Synology", "QNAP",
      "TP-Link", "Zyxel", "Check Point", "WatchGuard", "Kubernetes", "npm", "PyPI", "GitHub", "OpenSSL", "Apache", "Nginx",
      "Jenkins", "Salesforce", "Okta", "Cloudflare", "AWS", "Azure", "Meta", "WhatsApp", "JetBrains", "Mattermost", "Elastic", "HPE"],
    groups: ["LockBit", "Akira", "Qilin", "Black Basta", "BlackCat", "ALPHV", "Cl0p", "Clop", "RansomHub", "Medusa", "Scattered Spider",
      "ShinyHunters", "Lazarus", "APT28", "APT29", "Sandworm", "Volt Typhoon", "Salt Typhoon", "Kimsuky", "Turla", "FIN7", "Lapsus",
      "Conti", "8Base", "INC Ransom", "DragonForce", "Interlock", "SafePay", "Play ransomware", "Badbox", "ClickFix"],
  },
  ia: {
    vendors: [["OpenAI", "ChatGPT", "Sora", "Codex"], ["Anthropic", "Claude"], ["Google", "Gemini", "DeepMind"], ["Meta", "Llama"],
      ["Mistral"], ["Microsoft", "Copilot"], ["xAI", "Grok"], ["Nvidia"], ["Apple"], ["Amazon", "AWS"], ["DeepSeek"],
      ["Alibaba", "Qwen"], ["Hugging Face"], ["Perplexity"]],
    groups: ["GPT", "Gemini", "Claude", "Llama", "Mistral", "DeepSeek", "Qwen", "Grok", "Sora", "Veo", "Codex", "Copilot", "Nano Banana"],
  },
};
const rx = (w) => new RegExp(`(^|[^\\p{L}\\p{N}])${w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\p{L}])`, "iu");
function countBy(list, names) {
  const out = [];
  for (const n of names) {
    const keys = Array.isArray(n) ? n : [n], res = keys.map(rx);
    const c = list.filter((it) => res.some((r) => r.test(it.title))).length;
    if (c) out.push([keys[0], c]);
  }
  return out.sort((a, b) => b[1] - a[1]);
}
function nextPatchTuesday(from = new Date()) {
  for (let m = 0; m < 3; m++) {
    const d = new Date(from.getFullYear(), from.getMonth() + m, 1);
    const firstTue = 1 + ((2 - d.getDay() + 7) % 7);
    const pt = new Date(d.getFullYear(), d.getMonth(), firstTue + 7, 19);
    if (pt > from) return pt;
  }
}
function renderRail() {
  const week = state.items.filter((i) => hours(i.published) < 24 * 7);
  // activité jour par jour
  const days = [...Array(7)].map((_, k) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - 6 + k); return d; });
  const per = days.map((d) => {
    const end = new Date(d); end.setDate(end.getDate() + 1);
    const its = week.filter((i) => { const t = new Date(i.published); return t >= d && t < end; });
    const hot = state.domain === "cyber" ? its.filter((i) => sevOf(i) >= 2 || i.kev).length : its.filter(isOfficial).length;
    return [d, its.length, hot];
  });
  const max = Math.max(1, ...per.map((p) => p[1]));
  const hotLabel = state.domain === "cyber" ? "importantes" : "annonces officielles";
  let foot = "";
  if (state.domain === "cyber") {
    const pt = nextPatchTuesday(), dd = Math.ceil((pt - new Date()) / 864e5);
    foot = `<p class="foot">Prochain Patch Tuesday : <b>${pt.toLocaleDateString("fr-FR", { weekday: "short", day: "numeric", month: "long" })}</b>, dans ${dd} jour${dd > 1 ? "s" : ""}</p>`;
  }
  $("#brief").innerHTML = `<h3>Activité sur 7 jours <span>${week.length} actualités</span></h3>
    <div class="spark">${per.map(([d, n, h], k) => `<div class="day${k === 6 ? " today" : ""}" title="${n} actualités, dont ${h} ${hotLabel}">
      <div class="col"><span class="tot" style="height:${(n / max) * 100}%"><span class="hot" style="height:${n ? (h / n) * 100 : 0}%"></span></span></div>
      <small>${d.toLocaleDateString("fr-FR", { weekday: "narrow" })}</small></div>`).join("")}</div>
    <p class="legend"><i class="lt"></i>toutes <i class="lh"></i>${hotLabel}</p>${foot}`;
  // qui revient le plus dans les titres
  const E = ENTITIES[state.domain];
  const vendors = countBy(week, E.vendors).slice(0, 6), groups = countBy(week, E.groups).slice(0, 8);
  const vmax = Math.max(1, ...vendors.map((v) => v[1]));
  const vTitle = state.domain === "cyber" ? "Éditeurs les plus cités" : "Acteurs les plus cités";
  const gTitle = state.domain === "cyber" ? "Groupes et campagnes" : "Modèles et produits cités";
  $("#kev").innerHTML = (vendors.length ? `<h3>${vTitle} <span>7 jours</span></h3><div class="ranks">${vendors.map(([n, c]) =>
    `<button class="rank" data-q="${esc(n)}"><span>${esc(n)}</span><span class="rbar"><i style="width:${(c / vmax) * 100}%"></i></span><b>${c}</b></button>`).join("")}</div>` : "")
    + (groups.length ? `<h3 class="sub">${gTitle}</h3><div class="chips">${groups.map(([n, c]) => `<button data-q="${esc(n)}">${esc(n)}<b>${c}</b></button>`).join("")}</div>` : "");
}

// ------------------------------------------------------------------ fil
function item(it) {
  const read = state.read.has(it.id), fav = !!state.favs[it.id], open = state.open.has(it.id);
  const others = it.sources.slice(1);
  const links = [
    ...others.map((s) => `<a href="${esc(safeUrl(s.url))}" ${ext}>${esc(s.name)}</a>`),
    ...it.cves.slice(0, 8).map((c) => `<a href="https://nvd.nist.gov/vuln/detail/${esc(c)}" ${ext}><code>${esc(c)}</code></a>`),
    it.lang === "en" ? `<a href="https://translate.google.com/translate?sl=en&tl=fr&u=${encodeURIComponent(it.url)}" ${ext}>Traduire en français</a>` : "",
  ].filter(Boolean);
  return `<article class="item cat-${catOf(it)} sev-${it.severity} ${read ? "read" : ""} ${open ? "open" : ""}" data-id="${esc(it.id)}">
    <div><a class="title" href="${esc(safeUrl(it.url))}" ${ext}>${isNew(it) ? '<span class="unread" title="Nouveau"></span>' : ""}${esc(it.title)}</a></div>
    <div class="acts">
      <button class="exp-btn" title="Détails" aria-label="Détails"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="${open ? "m6 15 6-6 6 6" : "m6 9 6 6 6-6"}"/></svg></button>
      <button class="fav ${fav ? "on" : ""}" title="Favori" aria-label="Favori"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="m12 3.5 2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/></svg></button>
      <button class="mark" title="${read ? "Marquer non lu" : "Marquer lu"}" aria-label="Lu"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${read ? '<circle cx="12" cy="12" r="6"/>' : '<path d="m5 12.5 4.5 4.5L19 7.5"/>'}</svg></button>
    </div>
    <div class="meta">
      <span class="tag cat">${esc(CAT_LABEL()[catOf(it)] || "")}</span>
      ${state.domain === "cyber" && it.severity === "critique" ? '<span class="tag crit">Critique</span>' : ""}
      ${state.domain === "cyber" && it.kev ? '<span class="tag exp" title="Confirmée par le catalogue CISA des failles activement exploitées">Exploitée</span>' : ""}
      <span class="src">${esc(it.sources[0].name)}${others.length ? ` +${others.length}` : ""}</span>
      ${isOfficial(it) ? `<span class="off" title="${state.domain === "cyber" ? "Confirmé par une source officielle (CERT, agence publique)" : "Annonce officielle (laboratoire, éditeur)"}">✓</span>` : ""}

      <span>${timeAgo(it.published)}</span>
    </div>
    ${it.summary ? `<p class="sum">${esc(it.summary)}</p>` : ""}
    <div class="more">
      <span>Fiabilité ${it.reliability}/5, ${plural(it.sources.length, "source", "sources")}, article en ${it.lang === "fr" ? "français" : "anglais"}</span>
      ${links.length ? `<div class="links">${links.join("")}</div>` : ""}
    </div>
  </article>`;
}

// filtres : chaque liste devient une rangée de boutons segmentés, synchronisée avec le <select> d'origine
function buildSegs() {
  for (const sel of document.querySelectorAll(".filters select")) {
    const seg = document.createElement("div");
    seg.className = "seg"; seg.setAttribute("role", "radiogroup"); seg.dataset.for = sel.id;
    seg.innerHTML = [...sel.options].map((o) => `<button type="button" role="radio" data-v="${esc(o.value)}">${esc(o.text)}</button>`).join("");
    seg.addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b || sel.value === b.dataset.v) return;
      sel.value = b.dataset.v; sel.dispatchEvent(new Event("change"));
    });
    sel.after(seg);
  }
}
function syncSegs() {
  for (const seg of document.querySelectorAll(".seg")) {
    const v = document.getElementById(seg.dataset.for).value;
    for (const b of seg.children) { const on = b.dataset.v === v; b.classList.toggle("on", on); b.setAttribute("aria-checked", on); }
  }
}

function render() {
  syncSegs();
  const all = base();
  renderOverview();
  renderRail();
  renderSide(all);
  const list = listItems(all);
  const L = CAT_LABEL();
  $("#listTitle").textContent = state.cat ? (state.view === "tout" ? L[state.cat] : `${L[state.cat]}, ${VIEW_TITLE[state.view].toLowerCase()}`) : VIEW_TITLE[state.view];
  $("#listCount").textContent = list.length ? plural(list.length, "actualité", "actualités") : "";
  if (!list.length) {
    $("#pager").hidden = true;
    $("#list").innerHTML = `<p class="empty">Aucune actualité ne correspond.</p>`;
    return;
  }
  // pagination : 25 articles par page, retour à la page 1 dès que la sélection change
  const key = [state.domain, state.view, state.cat, $("#q").value.trim(), ...["period", "sev", "lang"].map((id) => $("#" + id).value), $("#trusted").checked, $("#hideRead").checked].join("|");
  if (key !== state.pageKey) { state.pageKey = key; state.page = 1; }
  const pages = Math.max(1, Math.ceil(list.length / PER_PAGE));
  state.page = Math.min(Math.max(1, state.page || 1), pages);
  renderPager(pages);
  let html = "", last = "";
  for (const it of list.slice((state.page - 1) * PER_PAGE, state.page * PER_PAGE)) {
    if (state.view !== "une") {
      const d = dayLabel(it.published);
      if (d !== last) { html += `<h3 class="day">${esc(d)}</h3>`; last = d; }
    }
    html += item(it);
  }
  $("#list").innerHTML = html;
}

const PER_PAGE = 25;
const ARROW_L = '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M19 12H5"/><path d="m11 18-6-6 6-6"/></svg>';
const ARROW_R = '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>';
function pageList(cur, n) {
  if (n <= 7) return Array.from({ length: n }, (_, i) => i + 1);
  const set = new Set([1, n, cur - 1, cur, cur + 1].filter((p) => p >= 1 && p <= n));
  if (cur <= 3) [2, 3, 4].forEach((p) => set.add(p));
  if (cur >= n - 2) [n - 3, n - 2, n - 1].forEach((p) => set.add(p));
  const out = [], sorted = [...set].sort((a, b) => a - b);
  sorted.forEach((p, i) => { if (i && p - sorted[i - 1] > 1) out.push("…"); out.push(p); });
  return out;
}
function renderPager(n) {
  const pg = $("#pager");
  pg.hidden = n < 2;
  if (n < 2) { pg.innerHTML = ""; return; }
  const cur = state.page;
  pg.innerHTML = `<button class="pg nav" data-p="${cur - 1}" ${cur === 1 ? "disabled" : ""} aria-label="Page précédente">${ARROW_L}</button>`
    + pageList(cur, n).map((p) => p === "…" ? `<span class="pg gap">…</span>`
      : `<button class="pg${p === cur ? " on" : ""}" data-p="${p}" ${p === cur ? 'aria-current="page"' : ""}>${p}</button>`).join("")
    + `<button class="pg nav" data-p="${cur + 1}" ${cur === n ? "disabled" : ""} aria-label="Page suivante">${ARROW_R}</button>`;
}
$("#pager").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-p]");
  if (!b || b.disabled) return;
  state.page = +b.dataset.p;
  render();
  toTop();
});

// ------------------------------------------------------------------ actions
const find = (id) => state.all.find((i) => i.id === id) || state.favs[id];
function toggleRead(id, force) { (force ?? !state.read.has(id)) ? state.read.add(id) : state.read.delete(id); store.set("read", [...state.read]); }
function toggleFav(id) { if (state.favs[id]) delete state.favs[id]; else state.favs[id] = find(id); store.set("favs", state.favs); }
function toggleOpen(id) { state.open.has(id) ? state.open.delete(id) : state.open.add(id); }
function refresh(el) {
  el.outerHTML = item(find(el.dataset.id));
  $("#favCount").textContent = Object.keys(state.favs).length || "";
}
function closeNav() { document.body.classList.remove("nav"); }
function setView(v) { state.view = v; store.set("view", v); closeNav(); render(); toTop(); }
function setCat(c) { state.cat = c || null; store.set("cat_" + state.domain, state.cat); closeNav(); render(); toTop(); }

$("#list").addEventListener("click", (e) => {
  const el = e.target.closest(".item"); if (!el) return;
  const id = el.dataset.id;
  if (e.target.closest(".fav")) { toggleFav(id); refresh(el); }
  else if (e.target.closest(".mark")) { toggleRead(id); refresh(el); }
  else if (e.target.closest(".exp-btn")) { toggleOpen(id); refresh(el); }
  else if (e.target.closest("a.title")) { toggleRead(id, true); setTimeout(() => refresh(el), 50); }
  else if (!e.target.closest("a")) { toggleOpen(id); refresh(el); }
});
$(".rail").addEventListener("click", (e) => {
  const t = e.target.closest("button[data-q]");
  if (t) { $("#q").value = t.dataset.q; state.cat = null; setView("tout"); }
});
document.querySelectorAll(".switch").forEach((sw) => sw.addEventListener("click", (e) => {
  const b = e.target.closest("button[data-domain]"); if (b) setDomain(b.dataset.domain);
}));
window.addEventListener("hashchange", () => { const d = hashDomain(); if (d) setDomain(d); });
$("#views").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) setView(b.dataset.view); });
for (const sel of ["#cats", "#mcats", "#dist"]) $(sel).addEventListener("click", (e) => {
  const b = e.target.closest("button[data-cat]"); if (!b) return;
  setCat(state.cat === b.dataset.cat ? null : b.dataset.cat);
});
for (const id of FILTER_IDS) document.getElementById(id).addEventListener("change", () => { saveFilters(); render(); toTop(); });
let qt; $("#q").addEventListener("input", () => { clearTimeout(qt); qt = setTimeout(() => { render(); toTop(); }, 150); });
const runSearch = () => { clearTimeout(qt); render(); toTop(); };
$("#q").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("#q").blur(); runSearch(); } });
$("#qGo").addEventListener("click", () => { if ($("#q").value.trim()) runSearch(); else $("#q").focus(); });
$("#reset").onclick = () => {
  store.set("filters", {}); state.cat = null; store.set("cat_" + state.domain, null);
  $("#sev").value = "0"; $("#lang").value = ""; $("#period").value = "7";
  $("#hideRead").checked = false; $("#trusted").checked = false; $("#q").value = "";
  closeNav(); render();
};
const MARK_HTML = $("#markAll").innerHTML;
let undoRead = null;
function setMarkBtn() {
  const b = $("#markAll");
  b.innerHTML = undoRead ? '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/></svg>Annuler' : MARK_HTML;
  b.classList.toggle("undo", !!undoRead);
  b.title = undoRead ? "Remettre les articles dans leur état précédent" : "";
}
$("#markAll").onclick = () => {
  if (undoRead) { state.read = undoRead; undoRead = null; }
  else { undoRead = new Set(state.read); listItems(base()).forEach((i) => state.read.add(i.id)); }
  store.set("read", [...state.read]); setMarkBtn(); render();
};
$("#menuBtn").onclick = () => document.body.classList.toggle("nav");
$("#scrim").onclick = closeNav;
$("#sourcesBtn").onclick = async () => {
  closeNav();
  $("#sourcesDlg").showModal();
  $("#sourcesDlg h2").focus({ preventScroll: true }); // pas de contour sur la croix à l'ouverture
  if (!$("#sourcesList").querySelector("table")) $("#sourcesList").innerHTML = `<div class="sk-src">${[88, 72, 80, 64, 76, 70, 84, 60].map((w) => `<span class="sk" style="width:${w}%;height:12px"></span>`).join("")}</div>`;
  try {
    const data = await (await fetch("data/sources.json", { cache: "no-cache" })).json();
    const rows = data.sources.sort((a, b) => b.tier - a.tier || a.name.localeCompare(b.name)).map((s) =>
      `<tr><td>${esc(s.name)}</td><td>${esc((s.domains || ["cyber"]).map((d) => DOMAINS[d].short).join(" + "))}</td><td>${esc(s.lang.toUpperCase())}</td><td class="num">${s.tier}</td>${s.ok
        ? `<td class="num ok">${s.count}</td>` : `<td class="num ko" title="${esc(s.error)}">en panne</td>`}</tr>`).join("");
    const ok = data.sources.filter((s) => s.ok).length;
    $("#sourcesList").innerHTML = `<p>${ok} sources sur ${data.sources.length} ont répondu à la dernière collecte, ${timeAgo(data.generated)}.</p>
      <table><thead><tr><th>Source</th><th>Veille</th><th>Langue</th><th class="num">Fiabilité</th><th class="num">Articles</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch { $("#sourcesList").textContent = "État des sources indisponible."; }
};

// Fenêtre ouverte : la page derrière ne défile pas, sans toucher à sa mise en page (masquer la barre de défilement
// décalait le contenu sous Safari). Seule la liste des sources reçoit la molette et le glisser.
for (const ev of ["wheel", "touchmove"]) {
  $("#sourcesDlg").addEventListener(ev, (e) => {
    const list = $("#sourcesList");
    if (!list.contains(e.target)) return e.preventDefault();
    if (ev === "wheel" && ((e.deltaY < 0 && list.scrollTop <= 0) || (e.deltaY > 0 && list.scrollTop + list.clientHeight >= list.scrollHeight - 1))) e.preventDefault();
  }, { passive: false });
}
fetch("data/sources.json", { cache: "no-cache" }).then((r) => r.json()).then((d) => { $("#srcCount").textContent = d.sources.length; }).catch(() => { $("#srcCount").textContent = ""; });
buildSegs();
loadFilters();
load();
setInterval(() => { if (document.visibilityState === "visible" && !document.querySelector(".item.open")) render(); }, 6e4);
if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js");

// Filtres dépliés : on descend le menu pour les montrer en entier.
$("#filtersBox").addEventListener("toggle", (e) => {
  if (!e.target.open) return;
  const sc = $(".side-scroll");
  requestAnimationFrame(() => sc.scrollTo({ top: sc.scrollHeight, behavior: "smooth" }));
});

// La molette sur le menu de gauche ne fait défiler que le menu, jamais la page.
$(".side").addEventListener("wheel", (e) => {
  if (e.ctrlKey) return;
  const sc = $(".side-scroll");
  e.preventDefault();
  sc.scrollTop += e.deltaMode === 1 ? e.deltaY * 16 : e.deltaY;
}, { passive: false });

// Fonds d'écran : la liste vient de bg/list.json, généré au déploiement à partir des fichiers de site/bg.
let BGS = [["bg/1.webp", "bg/1-m.webp"]], bgIdx = 0, bgSeq = 0;
function applyBg(animate) {
  const [d, m] = BGS[bgIdx], root = document.documentElement.style;
  const set = () => { root.setProperty("--bg-url", `url("${d}")`); root.setProperty("--bg-url-m", `url("${m}")`); };
  $(".bgpick").hidden = BGS.length < 2;
  for (const b of ["#bgPrev", "#bgNext"]) $(b).title = `Fond ${bgIdx + 1} sur ${BGS.length}`;
  if (!animate || matchMedia("(prefers-reduced-motion: reduce)").matches) return set();
  // fondu enchaîné : chaque nouveau fond se pose par-dessus ce qui est affiché à l'instant (même en cliquant vite),
  // puis devient le fond de base ; les couches plus anciennes sont retirées sans saut.
  // Le nouveau fond reste en place comme couche du dessus (pas de bascule vers le fond de base à la fin : Safari
  // repeint ce changement avec un flash visible) ; seules les couches plus anciennes sont retirées.
  const my = ++bgSeq, img = new Image();
  img.src = innerWidth > 900 ? d : m;
  img.decode().catch(() => {}).then(() => {
    if (my !== bgSeq) return; // un clic plus récent a pris le relais
    const layer = document.createElement("div");
    layer.className = "bg-layer";
    layer.style.setProperty("--l-d", `url("${d}")`);
    layer.style.setProperty("--l-m", `url("${m}")`);
    const top = [...document.querySelectorAll(".bg-layer")].pop();
    top ? top.after(layer) : document.body.prepend(layer);
    requestAnimationFrame(() => requestAnimationFrame(() => layer.classList.add("in")));
    let finished = false;
    const done = () => {
      if (finished) return; finished = true;
      for (const l of [...document.querySelectorAll(".bg-layer")]) { if (l === layer) break; l.remove(); }
      set();
    };
    layer.addEventListener("transitionend", (e) => { if (e.propertyName === "opacity") done(); });
    setTimeout(done, 800);
  });
}
const stepBg = (n) => { bgIdx = (bgIdx + n + BGS.length) % BGS.length; store.set("bg", bgIdx); applyBg(true); };
$("#bgPrev").onclick = () => stepBg(-1);
$("#bgNext").onclick = () => stepBg(1);
applyBg(false);
fetch("bg/list.json", { cache: "no-cache" }).then((r) => r.json()).then((list) => {
  if (!Array.isArray(list) || !list.length) return;
  BGS = list.map((f) => [`bg/${f.d}`, `bg/${f.m || f.d}`]);
  bgIdx = Math.min(BGS.length - 1, Math.max(0, +store.get("bg", 0) || 0));
  applyBg(false);
  // préchargement discret des autres fonds pour un changement instantané
  setTimeout(() => BGS.forEach(([d, m]) => { new Image().src = innerWidth > 900 ? d : m; }), 3000);
}).catch(() => {});
}
