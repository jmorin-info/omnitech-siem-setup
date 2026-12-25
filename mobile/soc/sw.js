/* Service worker de la console OMNI SOC (/soc/) — OMNITECH, 12/11/2026 (v4 : CSP stricte, scripts dans app*.js).
 * - Coquille de l'application en cache versionné (VERSION) : ouverture instantanée et hors ligne.
 * - Navigation : réseau d'abord (délai 5 s), puis dernière coquille connue.
 * - Bibliothèques et images de /soc/ : cache d'abord.
 * - API /m/api/ : seules quelques lectures sont gardées (24 h au plus) pour l'écran hors ligne ;
 *   jamais les POST, le flux temps réel, la recherche ni les fiches entité. Purge à la déconnexion.
 * - Notifications push (VAPID) : le clic ouvre la page indiquée par le serveur (incident, entité).
 * - Mise à jour : la nouvelle version attend ; la page propose « Recharger » (message skip-waiting).
 */
"use strict";
const VERSION = "soc-v36-2026122501";
const SHELL_CACHE = "soc-shell-" + VERSION;
const DATA_CACHE = "soc-data-v1";
// Bibliothèques et textures lourdes (~3 Mo) : cache propre, PAS purgé quand VERSION change.
// À renommer (soc-libs-v2) uniquement si l'un de ces fichiers est remplacé.
const LIBS_CACHE = "soc-libs-v1";
// 25/12/2026 : chart.min.js rejoint ce cache. Il était dans la coquille : chaque nouvelle VERSION le retéléchargeait (205 Ko, environ 70 Ko
// compressés) dans chaque navigateur, alors que l'affichage par défaut ne s'en sert plus (graphiques de app-charts.js) et que la page ne le
// demande qu'à la première courbe de l'affichage classique. Il est maintenant gardé à sa première utilisation, et d'une version à l'autre.
const LIB_RE = /^\/soc\/(?:chart\.min\.js|globe\.gl\.min\.js|cytoscape\.min\.js|earth-[\w-]+\.(?:jpg|png))$/;
const CFG_CACHE = "soc-cfg";
const DATA_MAX_AGE_MS = 24 * 3600 * 1000;
const SHELL = [
  "/soc/", "/soc/manifest.webmanifest",
  "/soc/app-boot.js?v=2026112101", "/soc/app-theme.js?v=2026122406", "/soc/app-csp.js?v=2026112101", "/soc/app-loader.js?v=2026112101", "/soc/app.js?v=2026122501", "/soc/app-soar.js?v=2026122411", "/soc/app-v3.js?v=2026122501", "/soc/app-handlers.js?v=2026112601",
  "/soc/app-tokens.css?v=2026122406", "/soc/app-base.css?v=2026122411", "/soc/app-professional.css?v=2026122411", "/soc/app-professional.js?v=2026122406", "/soc/app-admin.js?v=2026122407", "/soc/app-interactions.js?v=2026122406", "/soc/app-kpi.js?v=2026122406", "/soc/app-modules.js?v=2026122411", "/soc/app-modules.css?v=2026112401", "/soc/app-evidence.js?v=2026122211", "/soc/app-evidence.css?v=2026122211", "/soc/app-site.js?v=2026122501", "/soc/app-cases.js?v=2026122501", "/soc/app-dlp.js?v=2026122501", "/soc/app-dlp-cases.js?v=2026122501", "/soc/app-dlp.css?v=2026122412", "/soc/app-shell.css?v=2026122501", "/soc/app-cases.css?v=2026122105", "/soc/app-admin.css?v=2026122411", "/soc/app-exploit.css?v=2026122411", "/soc/app-epure.css?v=2026122408", "/soc/app-charts.css?v=2026122406", "/soc/app-exploit.js?v=2026122211", "/soc/app-epure.js?v=2026122406", "/soc/app-epure-e5.css?v=2026122406", "/soc/app-epure-e5.js?v=2026122406", "/soc/app-platform.js?v=2026122411", "/soc/app-platform.css?v=2026122406", "/soc/app-charts.js?v=2026122406",
  "/soc/icons/icon-192.png", "/soc/icons/icon-512.png", "/soc/icons/maskable-192.png",
  "/soc/icons/badge-96.png", "/soc/icons/favicon-32.png", "/soc/icons/apple-touch-180.png"
];
// lectures gardées pour l'écran hors ligne (chemin exact, paramètres compris dans la clé)
const DATA_OK = new Set(["me", "kpis", "timeseries", "by-tactic", "top-detections", "top-sources", "cases",
  "attack-matrix", "health", "risk", "kpi-trend", "siem-ops", "soar", "detections", "leaks2", "geo", "guidance", "site",
  "case-groups", "attack-graph", "entities"]);

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(SHELL_CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: "reload" })))));
  // pas de skipWaiting ici : la page propose la mise à jour (sauf première installation, sans page contrôlée)
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    const ks = await caches.keys();
    // on ne touche qu'à nos propres caches (la PWA /m/ partage l'origine)
    await Promise.all(ks.filter((k) => k.startsWith("soc-shell-") && k !== SHELL_CACHE).map((k) => caches.delete(k)));
    await purgeOldData();
    await self.clients.claim();
  })());
});

self.addEventListener("message", (e) => {
  const d = e.data || {};
  if (d.type === "skip-waiting") self.skipWaiting();
  else if (d.type === "purge-data") e.waitUntil(purgeData());
  else if (d.type === "cfg") e.waitUntil(setCfg(d.cfg || {}));
  else if (d.type === "version" && e.source) e.source.postMessage({ type: "version", version: VERSION });
});

// 25/12/2026 : numéro de purge. Une lecture partie avant une purge (déconnexion, session expirée, connexion d'un autre compte, mode hors
// ligne coupé) et qui répond après n'est plus rangée dans le cache : elle appartenait à la session précédente.
let DATA_EPOCH = 0;
function purgeData() { DATA_EPOCH++; return caches.delete(DATA_CACHE); }

async function getCfg() {
  try { const r = await (await caches.open(CFG_CACHE)).match("/soc/__cfg"); return r ? await r.json() : {}; } catch (_) { return {}; }
}
async function setCfg(cfg) {
  const c = await caches.open(CFG_CACHE);
  await c.put("/soc/__cfg", new Response(JSON.stringify(cfg), { headers: { "Content-Type": "application/json" } }));
  if (cfg.offline === false) await purgeData();
}
async function purgeOldData() {
  try {
    const c = await caches.open(DATA_CACHE);
    for (const req of await c.keys()) {
      const r = await c.match(req); const t = +(r && r.headers.get("X-SOC-Date")) || 0;
      if (Date.now() - t > DATA_MAX_AGE_MS) await c.delete(req);
    }
  } catch (_) {}
}

function withTimeout(p, ms) {
  return new Promise((res, rej) => { const t = setTimeout(() => rej(new Error("délai")), ms); p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); }); });
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const u = new URL(req.url);
  if (u.origin !== self.location.origin) return;

  // API : lectures autorisées seulement, réseau d'abord
  if (u.pathname.startsWith("/m/api/")) {
    const name = u.pathname.slice(7);
    if (!DATA_OK.has(name)) return;
    e.respondWith(apiNetworkFirst(req));
    return;
  }
  if (!u.pathname.startsWith("/soc/")) return;

  // navigation : réseau d'abord avec délai, puis coquille en cache
  if (req.mode === "navigate") {
    e.respondWith((async () => {
      try {
        const r = await withTimeout(fetch(req), 5000);
        if (r && r.ok) { const c = await caches.open(SHELL_CACHE); c.put("/soc/", r.clone()); }
        return r;
      } catch (_) {
        const c = await caches.open(SHELL_CACHE);
        return (await c.match("/soc/")) || new Response("<h1>Console SOC hors ligne</h1><p>Aucune copie locale disponible.</p>",
          { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
    })());
    return;
  }
  if (u.pathname === "/soc/sw.js") return;
  // fichiers statiques de /soc/ : cache d'abord, puis réseau (et mise en cache)
  e.respondWith((async () => {
    if (LIB_RE.test(u.pathname)) {
      const lc = await caches.open(LIBS_CACHE);
      const lh = await lc.match(req, { ignoreSearch: true });
      if (lh) return lh;
      const lr = await fetch(req);
      // une réponse 200 qui n'est ni un script ni une image (page d'un proxy) ne doit pas rester en cache
      const lt = (lr && lr.headers && lr.headers.get("content-type")) || "";
      if (lr && lr.ok && lr.type === "basic" && /javascript|^image\//.test(lt)) lc.put(req, lr.clone());
      return lr;
    }
    const c = await caches.open(SHELL_CACHE);
    const hit = await c.match(req, { ignoreSearch: !/^\/soc\/app[\w-]*\.(?:js|css)$/.test(u.pathname) });
    if (hit) return hit;
    const r = await fetch(req);
    // 23/12/2026 : un app*.js / app*.css versionné absent de la coquille signifie que la page et ce service worker sont de versions
    // différentes : on sert le réseau mais on ne le garde pas (sinon le contenu récent serait rangé sous l'ancien numéro, état mixte durable).
    const versioned = /^\/soc\/app[\w-]*\.(?:js|css)$/.test(u.pathname) && u.search;
    if (r && r.ok && r.type === "basic" && !versioned && !/\.(html)$/.test(u.pathname)) c.put(req, r.clone());
    return r;
  })());
});

async function apiNetworkFirst(req) {
  const cfg = await getCfg();
  const keep = cfg.offline !== false;
  const epoch = DATA_EPOCH;
  try {
    const r = await fetch(req);
    if (keep && r.ok) {
      const body = await r.clone().arrayBuffer();
      const h = new Headers(r.headers); h.set("X-SOC-Date", String(Date.now()));
      const store = await caches.open(DATA_CACHE);
      if (epoch === DATA_EPOCH) store.put(req, new Response(body, { status: 200, headers: h }));
    } else if (r.status === 401) {
      await purgeData(); // session expirée : on ne garde rien
    }
    return r;
  } catch (err) {
    if (keep) {
      const hit = await (await caches.open(DATA_CACHE)).match(req);
      const t = hit ? +(hit.headers.get("X-SOC-Date")) || 0 : 0;
      if (hit && Date.now() - t < DATA_MAX_AGE_MS) {
        const h = new Headers(hit.headers); h.set("X-SOC-Cache", String(t));
        return new Response(await hit.arrayBuffer(), { status: 200, headers: h });
      }
    }
    throw err;
  }
}

// ----- notifications push -----
self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { try { d = { body: e.data.text() }; } catch (__) { d = {}; } }
  const url = typeof d.url === "string" && d.url.startsWith("/soc/") ? d.url : "/soc/#p=incidents";
  const crit = d.sev === "critical" || d.sev === "high";
  e.waitUntil(self.registration.showNotification(d.title || "Alerte SIEM", {
    body: d.body || "Ouvrir la console pour le détail.",
    icon: "/soc/icons/icon-192.png",
    badge: "/soc/icons/badge-96.png",
    tag: d.tag || "omni-soc",
    renotify: true,
    requireInteraction: crit,
    timestamp: Date.now(),
    vibrate: crit ? [200, 80, 200, 80, 200] : [120, 60, 120],
    data: { url },
    actions: [{ action: "ouvrir", title: "Ouvrir" }, { action: "incidents", title: "Incidents" }]
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = e.action === "incidents" ? "/soc/#p=incidents" : ((e.notification.data && e.notification.data.url) || "/soc/#p=incidents");
  e.waitUntil((async () => {
    const ws = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const w of ws) {
      if (new URL(w.url).pathname.startsWith("/soc/")) {
        try { await w.focus(); } catch (_) {}
        w.postMessage({ type: "open", url });
        return;
      }
    }
    await self.clients.openWindow(url);
  })());
});

// le navigateur a renouvelé l'abonnement : on le redéclare au serveur (session requise)
self.addEventListener("pushsubscriptionchange", (e) => {
  e.waitUntil((async () => {
    try {
      const k = await (await fetch("/m/api/vapid", { credentials: "same-origin" })).json();
      const key = Uint8Array.from(atob((k.publicKey + "=".repeat((4 - k.publicKey.length % 4) % 4)).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
      await fetch("/m/api/subscribe", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ subscription: sub }) });
    } catch (_) {}
  })());
});
