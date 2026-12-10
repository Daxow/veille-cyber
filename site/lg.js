// Verre liquide façon Apple, d'après la méthode décrite par Chris Feijoo (kube.io, « Liquid Glass in the browser ») :
// - le bord du panneau est modélisé comme une lentille convexe (profil « squircle ») ;
// - la déviation de la lumière est calculée avec la loi de Snell (verre n = 1,5) ;
// - elle est codée dans une carte de déplacement (rouge = X, vert = Y) appliquée au fond par un filtre SVG
//   feDisplacementMap utilisé en backdrop-filter ;
// - le reflet est un liseré CSS d'un pixel (style.css), plus discret qu'une carte spéculaire.
// Le backdrop-filter avec filtre SVG ne marche que dans Chrome et Edge : ailleurs, le CSS garde un verre flouté.
(() => {
  const SEL = ".side, .rail .panel, .search, #markAll, .bgpick, .mswitch, dialog, .item.open, .pager";
  const chromium = !!(navigator.userAgentData?.brands || []).some((b) => /Chromium/.test(b.brand));
  const N = 1.5, SAMPLES = 128;
  const svgNS = "http://www.w3.org/2000/svg";

  // profil de la lentille et déviation normalisée (0 au bord intérieur du biseau, 1 au maximum)
  const height = (x) => Math.pow(1 - Math.pow(1 - x, 4), 1 / 4);
  const profile = (() => {
    const out = new Float32Array(SAMPLES), eps = 1e-3;
    let max = 0;
    for (let i = 0; i < SAMPLES; i++) {
      const x = Math.min(1 - eps, Math.max(eps, i / (SAMPLES - 1)));
      const slope = (height(x + eps) - height(x - eps)) / (2 * eps);
      const a = Math.atan(slope);                       // angle d'incidence (rayon vertical, normale inclinée)
      const r = Math.asin(Math.sin(a) / N);             // angle réfracté
      const d = Math.tan(a - r) * (1 - height(x) * 0.5); // déviation latérale, plus forte où le verre est fin
      out[i] = d; max = Math.max(max, d);
    }
    for (let i = 0; i < SAMPLES; i++) out[i] /= max || 1;
    return out;
  })();

  let defs;
  function ensureDefs() {
    if (defs) return defs;
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("aria-hidden", "true");
    svg.style.cssText = "position:absolute;width:0;height:0;overflow:hidden";
    svg.setAttribute("color-interpolation-filters", "sRGB");
    defs = document.createElementNS(svgNS, "defs");
    svg.appendChild(defs); document.body.appendChild(svg);
    return defs;
  }

  // distance signée à un rectangle arrondi (négative à l'intérieur) et normale sortante
  function sdf(px, py, w, h, r) {
    const qx = Math.abs(px - w / 2) - (w / 2 - r), qy = Math.abs(py - h / 2) - (h / 2 - r);
    const ox = Math.max(qx, 0), oy = Math.max(qy, 0);
    const d = Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - r;
    let nx, ny;
    if (qx > 0 && qy > 0) { const l = Math.hypot(qx, qy) || 1; nx = qx / l; ny = qy / l; }
    else if (qx > qy) { nx = 1; ny = 0; } else { nx = 0; ny = 1; }
    return [d, nx * Math.sign(px - w / 2 || 1), ny * Math.sign(py - h / 2 || 1)];
  }

  function maps(w, h, radius, bezel) {
    const k = Math.min(1, 700 / Math.max(w, h));          // carte réduite pour les grands panneaux
    const cw = Math.max(2, Math.round(w * k)), ch = Math.max(2, Math.round(h * k));
    const disp = document.createElement("canvas");
    disp.width = cw; disp.height = ch;
    const di = disp.getContext("2d").createImageData(cw, ch);
    for (let y = 0; y < ch; y++) for (let x = 0; x < cw; x++) {
      const px = (x + 0.5) / k, py = (y + 0.5) / k;
      const [d, nx, ny] = sdf(px, py, w, h, radius);
      const inside = -d, o = (y * cw + x) * 4;
      let dx = 0, dy = 0;
      if (inside >= 0 && inside < bezel) {
        const t = 1 - inside / bezel;                      // 1 au bord, 0 vers l'intérieur
        const m = profile[Math.round((1 - t) * (SAMPLES - 1))] * t;
        dx = -nx * m; dy = -ny * m;                        // on va chercher le fond vers l'intérieur : effet loupe sur le bord
      }
      di.data[o] = 128 + dx * 127; di.data[o + 1] = 128 + dy * 127; di.data[o + 2] = 128; di.data[o + 3] = 255;
    }
    disp.getContext("2d").putImageData(di, 0, 0);
    return disp.toDataURL();
  }

  let seq = 0;
  function apply(el) {
    const w = Math.round(el.offsetWidth), h = Math.round(el.offsetHeight);
    if (w < 8 || h < 8) return;
    const key = `${w}x${h}`;
    if (el.dataset.lgKey === key) return;
    el.dataset.lgKey = key;
    const cs = getComputedStyle(el);
    const radius = Math.min(parseFloat(cs.borderTopRightRadius) || 0, w / 2, h / 2);
    const bezel = Math.min(14, Math.min(w, h) / 2);
    const scale = Math.min(12, Math.max(6, Math.min(w, h) * 0.2)); // réfraction volontairement légère
    const disp = maps(w, h, Math.max(radius, 1), bezel);
        if (!chromium) return;
    const id = el.dataset.lgId || (el.dataset.lgId = "lg" + ++seq);
    let f = document.getElementById(id);
    if (!f) { f = document.createElementNS(svgNS, "filter"); f.id = id; ensureDefs().appendChild(f); }
    f.setAttribute("filterUnits", "userSpaceOnUse"); f.setAttribute("primitiveUnits", "userSpaceOnUse");
    f.setAttribute("x", 0); f.setAttribute("y", 0); f.setAttribute("width", w); f.setAttribute("height", h);
    f.innerHTML = `<feGaussianBlur in="SourceGraphic" stdDeviation="14" result="b"/>
      <feImage href="${disp}" x="0" y="0" width="${w}" height="${h}" preserveAspectRatio="none" result="m"/>
      <feDisplacementMap in="b" in2="m" scale="${scale}" xChannelSelector="R" yChannelSelector="G" result="r"/>
      <feColorMatrix in="r" type="saturate" values="1.5"/>`;
    el.style.setProperty("--lg-filter", `url(#${id})`);
    el.classList.add("lg-on");
  }

  function init() {
    const els = [...document.querySelectorAll(SEL)];
    const ro = new ResizeObserver((entries) => { for (const e of entries) apply(e.target); });
    for (const el of els) { el.classList.add("lg"); ro.observe(el); }
    // les panneaux de droite et les articles sont re-rendus ou changent d'état : on suit les deux
    new MutationObserver(() => {
      for (const el of document.querySelectorAll(SEL)) if (!el.classList.contains("lg")) { el.classList.add("lg"); ro.observe(el); }
      for (const el of document.querySelectorAll(".lg")) if (!el.matches(SEL)) {
        el.classList.remove("lg", "lg-on"); el.style.removeProperty("--lg-filter"); delete el.dataset.lgKey; ro.unobserve(el);
      }
    }).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["class"] });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
