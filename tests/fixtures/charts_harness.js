/* Node harness for mobile/soc/app-charts.js: a minimal DOM stub, synthetic series only.
 * Usage: node charts_harness.js <path to app-charts.js>   Prints one JSON object (see the end of the file). */
"use strict";
function Elt(tag) {
  this.tagName = tag; this.children = []; this.attrs = {}; this._text = ""; this.style = {}; this.listeners = {};
  this.className = ""; this.hidden = false; this.parentNode = null; this.isConnected = true;
  this.clientWidth = 640; this.clientHeight = 200; this.offsetWidth = 120; this.offsetHeight = 40;
}
Elt.prototype.setAttribute = function (k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); };
Elt.prototype.getAttribute = function (k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; };
Elt.prototype.appendChild = function (c) { c.parentNode = this; this.children.push(c); return c; };
Elt.prototype.addEventListener = function (t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); };
Elt.prototype.fire = function (t, ev) { (this.listeners[t] || []).forEach(function (f) { f(ev || {}); }); };
Object.defineProperty(Elt.prototype, "textContent", {
  get: function () { return this._text + this.children.map(function (c) { return c.textContent; }).join(""); },
  set: function (v) { this._text = String(v); this.children = []; }
});
Elt.prototype.contains = function (n) { return n === this || this.children.some(function (c) { return c.contains(n); }); };
Elt.prototype.all = function () { var r = [this]; this.children.forEach(function (c) { r = r.concat(c.all()); }); return r; };
Elt.prototype.byClass = function (cls) { return this.all().filter(function (n) { return (" " + n.className + " ").indexOf(" " + cls + " ") >= 0; }); };
Elt.prototype.querySelector = function (sel) { return this.byClass(sel.replace(/^\./, ""))[0] || null; };
Elt.prototype.getBoundingClientRect = function () { return { left: 0, top: 0, width: this.clientWidth, height: this.clientHeight }; };
Elt.prototype.focus = function () { global.document.activeElement = this; };
const emptyCalls = [];
global.window = global;
global.document = {
  documentElement: new Elt("html"), activeElement: null, listeners: {},
  createElement: function (t) { return new Elt(t); },
  createElementNS: function (ns, t) { return new Elt(t); },
  addEventListener: function () {}
};
document.documentElement.lang = "fr";
window.socEmpty = function (host, o) { host.textContent = ""; emptyCalls.push(o); const b = new Elt("div"); b.className = "ui-state"; host.appendChild(b); };
require(process.argv[2]);
const C = window.socChart, out = {};
function host() { return new Elt("div"); }
function svgOf(h) { return h.all().filter(function (n) { return n.tagName === "svg"; })[0]; }
function nan(h) { return h.all().some(function (n) { return Object.keys(n.attrs).some(function (k) { return /NaN|undefined|Infinity/.test(n.attrs[k]); }) || /NaN|undefined|Infinity/.test(n._text); }); }
function t(h, i) { return Date.UTC(2026, 11, 22, i, 0, 0); }
// 1. empty series -> the shared empty state, no svg
let h = host(); C.area(h, { points: [], emptyTitle: "Rien" });
out.empty = { svg: !!svgOf(h), emptyCalls: emptyCalls.length, title: emptyCalls[0] && emptyCalls[0].title };
// 2. a single value
h = host(); C.area(h, { points: [{ t: t(0, 3), v: 7 }], aria: "Titre" });
out.single = { svg: !!svgOf(h), line: h.byClass("sc-line").length, dots: h.byClass("sc-dot").length, aria: svgOf(h).attrs["aria-label"], role: svgOf(h).attrs.role, nan: nan(h) };
// 3. only zeros, and invalid numbers
h = host(); C.area(h, { points: [0, 0, 0, 0].map(function (v, i) { return { t: t(0, i), v: v }; }) });
out.zeros = { aria: svgOf(h).attrs["aria-label"], nan: nan(h), line: h.byClass("sc-line").length };
h = host(); C.area(h, { points: [null, -4, "x", NaN, 5].map(function (v, i) { return { t: t(0, i), v: v }; }) });
out.invalid = { nan: nan(h) };
// 4. large values: abbreviated ticks, exact value in the tooltip and the label
h = host(); C.area(h, { points: [1200000, 2500000, 980000, 3100000].map(function (v, i) { return { t: t(0, i), v: v }; }), unit: "x", partialLast: true });
const ticks = h.byClass("sc-tick").map(function (n) { return n.textContent; });
out.big = { ticks: ticks, aria: svgOf(h).attrs["aria-label"], dash: h.byClass("sc-dash").length, nan: nan(h) };
out.abbr = { a: C.abbr(950), b: C.abbr(1234), c: C.abbr(2500000), d: C.abbr(999999), e: C.abbr(0) };
out.ticksFor = { zero: C.niceTicks(0).ticks, one: C.niceTicks(1).ticks, seven: C.niceTicks(7).ticks, big: C.niceTicks(2500000).ticks };
out.trend = { up: C.trend([1, 1, 1, 1, 5, 5, 5, 5]), down: C.trend([5, 5, 5, 5, 1, 1, 1, 1]), flat: C.trend([3, 3, 3, 3]), short: C.trend([1, 9]) };
// 5. keyboard: arrows move the tooltip, Escape hides it, the exact value is announced
h = host(); C.area(h, { points: [10, 20, 30].map(function (v, i) { return { t: t(0, i), v: v }; }), unit: "det", partialLast: false });
const svg = svgOf(h), tip = h.byClass("sc-tip")[0], live = h.byClass("sc-sr")[0];
svg.fire("focus"); const afterFocus = tip.textContent;
svg.fire("keydown", { key: "ArrowLeft", preventDefault: function () {} }); const afterLeft = tip.textContent;
svg.fire("keydown", { key: "Home", preventDefault: function () {} }); const afterHome = tip.textContent, liveHome = live.textContent;
svg.fire("keydown", { key: "Escape", preventDefault: function () {} });
out.keyboard = { focus: afterFocus, left: afterLeft, home: afterHome, hiddenAfterEscape: tip.hidden, live: liveHome, tabindex: svg.attrs.tabindex };
// 6. columns: stacked series, legend, zero columns draw nothing
h = host(); C.columns(h, { cols: [{ label: "20/12", title: "2026-12-20", parts: [{ v: 5, tone: "ok", name: "OK" }, { v: 2, tone: "bad", name: "KO" }] }, { label: "21/12", title: "2026-12-21", parts: [{ v: 0, tone: "ok", name: "OK" }, { v: 0, tone: "bad", name: "KO" }] }], legend: [{ tone: "ok", name: "OK" }, { tone: "bad", name: "KO" }] });
out.columns = { bars: h.byClass("sc-bar").length, toneOk: h.byClass("sc-tone-ok").length, toneBad: h.byClass("sc-tone-bad").length, nan: nan(h), aria: svgOf(h).attrs["aria-label"] };
h = host(); C.columns(h, { cols: [{ label: "a", title: "a", v: 0 }, { label: "b", title: "b", v: 0 }] });
out.columnsZero = { bars: h.byClass("sc-bar").length, nan: nan(h) };
h = host(); C.columns(h, { cols: [{ label: "a", title: "a", v: 1 }] });
out.columnsOne = { bars: h.byClass("sc-bar").length, nan: nan(h) };
h = host(); C.columns(h, { cols: [] });
out.columnsEmpty = { svg: !!svgOf(h), emptyCalls: emptyCalls.length };
// 7. redraw of the same host replaces the content instead of piling it up
h = host(); const pts = [1, 2, 3].map(function (v, i) { return { t: t(0, i), v: v }; });
C.area(h, { points: pts }); C.area(h, { points: pts });
out.redraw = { svgs: h.all().filter(function (n) { return n.tagName === "svg"; }).length, tips: h.byClass("sc-tip").length };
// 8. English labels
document.documentElement.lang = "en";
h = host(); C.area(h, { points: pts });
out.english = { aria: svgOf(h).attrs["aria-label"] };
console.log(JSON.stringify(out));

