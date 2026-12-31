#!/usr/bin/env python3
"""
===============================================================================
File: test_panel_states.py
Project: HonkSec / GooseWatch web tests
Purpose:
  How the dashboard behaves while data loads, fails, or goes out of date, and
  how it works without a mouse:
    - loading, empty, filtered-out, error and stale states, with escaped text;
    - time limit, HTTP errors, unreadable answers and Retry in apiGet()/loadPanel();
    - data kept after a failed refresh, recovery, and late answers;
    - auto-refresh timing, pausing in a hidden tab, and leaving the list alone
      while it is being read;
    - keyboard shortcuts in every view, while typing, and when switched off;
    - Tab staying inside an open drawer, and focus going back afterwards;
    - labels, live region and table headers in the page itself.
  The page's own script runs in Node against a small stand-in for the browser,
  with fake timers and a fake server. No network and no real data: addresses
  are from RFC 5737.

Usage:
  python3 goosewatch/tests/test_panel_states.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)
PAGE = gw.INDEX_HTML
SCRIPT = re.search(r"<script>\n(.*?)</script>", PAGE, re.S).group(1)

# A stand-in for the browser: elements are created when the page asks for them.
BROWSER = r"""
class El {
  constructor(id, tag) {
    Object.assign(this, { id: id || "", tagName: tag || "DIV", dataset: {}, style: {}, attrs: {}, value: "", checked: false,
      hidden: false, disabled: false, open: false, title: "", tabIndex: -1, top: 500, isConnected: true, offsetHeight: 60,
      options: [{ text: "Last 7 days" }], selectedIndex: 0, rows: [], kids: [], items: [], textContent: "" });
    const names = this.names = new Set();
    this.classList = { add: n => names.add(n), remove: n => names.delete(n), contains: n => names.has(n),
      toggle: (n, on) => (on === undefined ? !names.has(n) : on) ? names.add(n) : names.delete(n) };
  }
  get innerHTML() { return this._html || ""; }
  set innerHTML(v) { this._html = v; this._first = v ? {} : null; this.draws = (this.draws || 0) + 1; }
  get firstChild() { return this._first || null; }
  setAttribute(n, v) { this.attrs[n] = v; }
  getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; }
  contains(x) { return x === this || this.items.includes(x); }
  querySelectorAll(sel) { return sel === "thead th" ? Array(7).fill(0) : this.items; }
  querySelector() { return this.items[0] || null; }
  closest(sel) { return sel === "table" ? this : null; }
  matches(sel) { return /^(INPUT|SELECT|TEXTAREA)$/.test(this.tagName) && /^input/.test(sel); }
  before(n) { n.above = this; }
  after() {} add() {} appendChild() {} remove() {} addEventListener() {} scrollIntoView() {} select() {} insertAdjacentHTML() {}
  focus() { document.activeElement = this; }
  blur() { document.activeElement = document.body; }
  click() { this.clicks = (this.clicks || 0) + 1; }
  showModal() { this.open = true; }
  getClientRects() { return [1]; }
  getBoundingClientRect() { return { top: this.top, left: 0, bottom: this.top + 10, height: 10, width: 10 }; }
}
const byId = {}, bySelector = {}, handlers = {};
const TAGS = { "f-q": "INPUT", "bb-search": "INPUT" };
const document = {
  hidden: false, body: new El("body"), activeElement: null,
  getElementById: id => byId[id] = byId[id] || new El(id, TAGS[id] || (/^tbl-|-body$/.test(id) && !/^(attention|ev-drawer|dossier)/.test(id) ? "TBODY" : "DIV")),
  querySelector: s => bySelector[s] = bySelector[s] || new El(s),
  querySelectorAll: s => (bySelector[s] || {}).items || [],
  createElement: t => new El("", t.toUpperCase()),
  addEventListener: (type, fn) => (handlers[type] = handlers[type] || []).push(fn),
};
document.activeElement = document.body;
const $ = id => document.getElementById(id);
const location = { search: "", hash: "", pathname: "/" }, history = { replaceState() {} };
const stored = {}, localStorage = { getItem: k => k in stored ? stored[k] : null, setItem: (k, v) => { stored[k] = v; } };
const window = { addEventListener() {}, scrollTo() {}, scrollY: 0, getSelection: () => null, matchMedia: () => ({ matches: false }) };
const innerWidth = 1200, innerHeight = 800;
class Option {}

// Fake clock: tick(ms) runs the timers that come due, in order.
let clock = 1700000000000, timers = [], timerId = 0;
Date.now = () => clock;
const setTimeout = (fn, ms) => { timers.push({ id: ++timerId, at: clock + (ms || 0), fn }); return timerId; };
const clearTimeout = id => { timers = timers.filter(t => t.id !== id); };
const settle = async () => { for (let i = 0; i < 60; i++) await Promise.resolve(); };
async function tick(ms) {
  const end = clock + ms;
  for (;;) {
    const next = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at)[0];
    if (!next) break;
    clearTimeout(next.id);
    clock = Math.max(clock, next.at);
    next.fn();
    await settle();
  }
  clock = end;
}

// Fake server: answers[path] is JSON data, a function, or one of the failures below.
const requests = [];
const HTTP = (status, body) => ({ http: status, body: JSON.stringify(body || {}) });
const GARBAGE = { http: 200, body: "<html>not json" }, OFFLINE = { offline: true }, HANGS = { hangs: true };
const EVENT = (id, extra) => ({ event_id: id, ts_local: "now", risk_label: "LOW", risk_code: 1, title: id, source_tool: "gooseeye", src_ip: "192.0.2.7", ...extra });
const answers = {
  "/api/events": { total: 2, events: [EVENT("a"), EVENT("b")] },
  "/api/attention": { devices: [], critical: 0, high: 0, other_events: 2, now_ms: 0 },
  "/api/telemetry": {}, "/api/summary": {}, "/api/scanners": { scanners: [], ports: [] }, "/api/suppressions": { rules: [] },
  "/api/feeds": { feeds: [] }, "/api/flockwatch": { latest: null }, "/api/intel/dossiers": { dossiers: [] },
  "/api/goosecage/status": { ok: true, history: [] }, "/api/pelicancase/list": { ok: true, bundles: [] },
  "/api/birdbrain/summary": {}, "/api/birdbrain/profiles": { profiles: [] }, "/api/birdbrain/drift": { candidates: [] },
  "/api/briefs": { briefs: [] }, "/api/greenbone/snapshot": { available: false },
};
async function fetch(url, opts) {
  const path = url.split("?")[0];
  requests.push(url);
  let a = answers[path];
  if (typeof a === "function") a = await a(url);
  if (a === undefined) a = HTTP(404, { error: "not found" });
  if (a.offline) throw new TypeError("Failed to fetch");
  if (a.hangs) return new Promise((_, no) => opts.signal.addEventListener("abort", () => no(new Error("aborted"))));
  return { ok: !a.http || a.http < 400, status: a.http || 200, text: async () => a.http ? a.body : JSON.stringify(a) };
}
const asked = path => requests.filter(u => u.split("?")[0] === path).length;
const notice = key => (GW_PANELS[key].notice || {}).innerHTML || "";
function press(key, target, extra) {
  const e = { key, target: target || document.body, prevented: false, preventDefault() { this.prevented = true; }, stopPropagation() {}, ...extra };
  handlers.keydown.forEach(fn => fn(e));
  return e;
}
"""


def run_page(steps: str, before: str = "") -> dict:
    """Load the dashboard script in Node, let the first load finish, run the steps, return what they put in `out`."""
    script = "\n".join([BROWSER, before, SCRIPT, "const out = {};",
                        "(async () => { await settle(); await tick(500);", steps,
                        "process.stdout.write(JSON.stringify(out)); })().catch(e => { console.error(e); process.exit(1); });"])
    done = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr[-3000:])
    return json.loads(done.stdout)


class PanelStates(unittest.TestCase):
    def test_states_have_a_text_label_and_escape_the_message(self) -> None:
        out = run_page("""
          for (const k in STATE_LABELS) out[k] = stateHtml(k, "<img src=x onerror=alert(1)>", k === "error" ? 'a"b' : "");
          out.row = stateInside($("tbl-events"), "empty", "x");""")
        row = out.pop("row")
        self.assertEqual(set(out), {"loading", "empty", "filtered", "error", "stale", "unloaded"})
        for kind, html in out.items():
            self.assertNotIn("<img", html)
            self.assertRegex(html, r"<strong>[A-Z][a-z ]+\.</strong>", kind)
            self.assertEqual("data-gw-action=\"retry\"" in html, kind == "error")
        self.assertIn('data-gw-value="a&quot;b"', out["error"])
        self.assertTrue(row.startswith('<tr><td colspan="7">'))

    def test_loading_is_shown_first(self) -> None:
        out = run_page("out.html = $('tbl-events').innerHTML; out.busy = $('tbl-events').attrs['aria-busy'];",
                       "answers['/api/events'] = HANGS;")
        self.assertIn("Loading.", out["html"])
        self.assertEqual(out["busy"], "true")

    def test_error_messages(self) -> None:
        out = run_page("""
          const why = async a => { answers["/x"] = a; try { await apiGet("/x"); return "no error"; } catch (e) { return e.message; } };
          out.http = await why(HTTP(500, { error: "bad request" }));
          out.denied = await why(HTTP(403, { error: "forbidden" }));
          out.plain = await why({ http: 502, body: "<html>" });
          out.garbage = await why(GARBAGE);
          out.offline = await why(OFFLINE);
          out.fine = await why({ a: 1 });
          const slow = why(HANGS);
          await settle(); await tick(29999); out.early = await Promise.race([slow, settle().then(() => "waiting")]);
          await tick(1); out.timeout = await slow;""")
        self.assertIn("HTTP 500: bad request", out["http"])
        self.assertIn("not allowed", out["denied"])
        self.assertIn("HTTP 502)", out["plain"])
        self.assertIn("invalid JSON", out["garbage"])
        self.assertIn("could not be reached", out["offline"])
        self.assertEqual((out["fine"], out["early"]), ("no error", "waiting"))
        self.assertIn("30 seconds", out["timeout"])

    def test_first_failure_is_an_error_not_an_empty_list(self) -> None:
        out = run_page("""
          out.rows = $("tbl-events").innerHTML; out.notice = notice("events");
          out.attention = $("attention-body").innerHTML; out.feeds = notice("feeds"); out.cage = $("goosecage-audit-list").innerHTML;
          out.rules = notice("rules"); out.live = $("gw-live").textContent;""",
                       """answers["/api/events"] = HTTP(500, { error: "<b>boom</b>" }); answers["/api/attention"] = OFFLINE;
                       answers["/api/goosecage/status"] = { ok: false, error: "no audit" };""")
        for key in ("rows", "attention", "cage"):
            self.assertIn("Not loaded.", out[key])
            self.assertNotIn("No open", out[key])
        self.assertIn("&lt;b&gt;boom", out["notice"])
        self.assertIn('data-gw-value="events"', out["notice"])
        self.assertEqual((out["feeds"], out["rules"]), ("", ""))   # the other panels loaded
        self.assertIn("Event stream", out["live"])

    def test_failed_refresh_keeps_data_and_recovers(self) -> None:
        out = run_page("""
          out.before = $("tbl-events").innerHTML;
          answers["/api/events"] = OFFLINE;
          out.ok = await loadEvents(0);
          out.kept = $("tbl-events").innerHTML; out.stale = notice("events");
          $("f-q").value = "other"; await loadEvents(0); out.other = notice("events");
          requests.length = 0;
          answers["/api/events"] = { total: 1, events: [EVENT("c")] };
          await retryPanel("events", new El("", "BUTTON"));
          out.requests = requests.map(u => u.split("?")[0]);
          out.after = $("tbl-events").innerHTML; out.clear = notice("events");""")
        self.assertFalse(out["ok"])
        self.assertEqual(out["before"], out["kept"])
        self.assertRegex(out["stale"], r"Out of date\..*Showing data from .*Retry")
        self.assertNotIn("before your last change", out["stale"])
        self.assertIn("before your last change", out["other"])
        self.assertEqual(out["requests"], ["/api/events"])
        self.assertIn('data-gw-value="c"', out["after"])
        self.assertEqual(out["clear"], "")

    def test_no_data_and_filtered_out_differ(self) -> None:
        steps = """
          const real = answers["/api/events"];
          answers["/api/events"] = url => url.includes("limit=1&") || url.endsWith("limit=1") ? { total: %d, events: [] } : { total: 0, events: [] };
          gwAnyEvents = null;
          await loadEvents(0); await loadAttention();
          out.rows = $("tbl-events").innerHTML; out.attention = $("attention-body").innerHTML;"""
        filtered, empty = run_page(steps % 9), run_page(steps % 0)
        self.assertIn("Nothing matches.", filtered["rows"])
        self.assertIn("No open critical or high alerts", filtered["attention"])
        self.assertIn("No data yet.", empty["rows"])
        self.assertNotIn("No open critical", empty["attention"])

    def test_rows_match_the_header_when_columns_change_offline(self) -> None:
        out = run_page("""
          const heads = () => ($("events-head").innerHTML.match(/<th /g) || []).length;
          const cells = () => ($("tbl-events").innerHTML.match(/<td/g) || []).length / 2;   // two events
          out.before = [heads(), cells()];
          answers["/api/events"] = OFFLINE; $("columns-panel").items = [new El("", "BUTTON")];
          requests.length = 0; changeColumns("toggle", "protocol"); out.asked = requests.length;
          out.after = [heads(), cells()];
          await applyView({ name: "x", params: { cols: "what,time", port: "22" } });   // the kept rows get the new columns too
          out.view = [heads(), cells()]; out.stale = notice("events");
          await loadEvents(0); $("tbl-events").innerHTML = "same"; renderTableHeads(); out.idle = $("tbl-events").innerHTML;""")
        self.assertEqual((out["before"], out["after"], out["view"]), ([7, 7], [8, 8], [2, 2]))
        self.assertEqual(out["asked"], 0)
        self.assertIn("before your last change", out["stale"])
        self.assertEqual(out["idle"], "same")

    def test_failed_export_says_why(self) -> None:
        out = run_page("""
          answers["/api/events/export"] = HTTP(400, { error: "bad format" }); await exportEvents("csv"); out.http = $("view-notice").textContent;
          answers["/api/events/export"] = OFFLINE; await exportEvents("csv"); out.offline = $("view-notice").textContent;""")
        self.assertIn("Nothing was exported", out["http"])
        self.assertIn("HTTP 400: bad format", out["http"])
        self.assertIn("could not be reached", out["offline"])

    def test_related_events_load_fail_and_retry_on_their_own(self) -> None:
        out = run_page("""
          const slot = () => $("ev-context").innerHTML;
          const context = { now_ms: 0, repeats: null, known: null, chain: null, burst: null, related: { events: [], window_hours: 24 } };
          answers["/api/event"] = url => ({ event: EVENT(url.split("id=")[1]), source: null, rules: [], now_ms: 0 });
          answers["/api/event/context"] = HANGS;
          openEventDrawer("a"); await settle(); out.loading = slot(); out.body = $("ev-drawer-body").innerHTML;
          let release; answers["/api/event/context"] = () => new Promise(ok => { release = () => ok(context); });
          openEventDrawer("b"); await settle(); const late = release;
          answers["/api/event/context"] = HTTP(500, { error: "<i>" });
          await openEventDrawer("c"); await settle(); out.error = slot();
          late(); await settle(); out.late = slot();
          answers["/api/event/context"] = context; requests.length = 0;
          await retryPanel("event-context", new El("", "BUTTON")); out.asked = [...requests]; out.shown = slot();
          answers["/api/event/context"] = HTTP(501, { error: "not installed" }); await loadEventContext("c"); out.off = slot();
          answers["/api/event"] = HTTP(404, { error: "no such event" }); await openEventDrawer("d"); out.gone = $("ev-drawer-body").innerHTML;""")
        self.assertIn("Loading.", out["loading"])
        self.assertIn("ev-context", out["body"])   # the event itself is not held up
        self.assertIn("&lt;i&gt;", out["error"])
        self.assertIn('data-gw-value="event-context"', out["error"])
        self.assertEqual(out["late"], out["error"])
        self.assertEqual(out["asked"], ["/api/event/context?id=c"])
        self.assertEqual(out["shown"].count("Not loaded."), 3)   # each unreadable part says so
        self.assertIn("No other stored event", out["shown"])
        for text in (out["off"], out["gone"]):
            self.assertIn("Not loaded.", text)
            self.assertNotIn("retry", text)

    def test_trends_are_fetched_only_when_shown(self) -> None:
        out = run_page("""
          const count = () => { const n = requests.filter(u => u.includes("trend=1")).length; requests.length = 0; return n; };
          $("columns-panel").items = [new El("", "BUTTON")];
          out.none = count(); changeColumns("toggle", "trend"); await settle(); out.on = count();
          changeColumns("up", "trend"); await settle(); out.moved = count(); changeColumns("toggle", "trend"); await settle(); out.off = count();""")
        self.assertEqual([out[k] for k in ("none", "on", "moved", "off")], [0, 1, 0, 0])

    def test_plugin_details_refresh_when_the_cards_do_not_change(self) -> None:
        out = run_page("""
          const feed = { tool_id: "gooseeye", status: "ONLINE", health_state: "DEGRADED", health_reason: "Demo reason", last_run: { status: "ok", duration_ms: 850 } };
          answers["/api/feeds"] = { feeds: [feed] };
          await loadFeeds(); openFeedDetails("gooseeye"); out.card = $("module-feeds-strip").innerHTML; const draws = $("module-feeds-strip").draws;
          feed.last_run = { status: "ok", duration_ms: 910 };   // only the details show this
          await loadFeeds(); out.same = draws === $("module-feeds-strip").draws; out.facts = $("feed-facts").innerHTML;""")
        self.assertIn("DEGRADED", out["card"])   # the health state, although the heartbeat is recent
        self.assertIn("Demo reason", out["card"])
        self.assertTrue(out["same"])
        self.assertIn("910 ms", out["facts"])

    def test_plugin_details_say_when_they_are_out_of_date(self) -> None:
        out = run_page("""
          answers["/api/feeds"] = { feeds: [{ tool_id: "gooseeye", status: "ONLINE", activity_7d: [0, 1], plugin_settings: [] }] };
          await loadFeeds(); openFeedDetails("gooseeye"); out.focus = document.activeElement.id;
          const facts = () => $("feed-facts").innerHTML;
          out.fresh = facts(); const n = [$("feed-facts").draws, $("feed-settings").draws];
          await loadFeeds(); out.same = String(n) === String([$("feed-facts").draws, $("feed-settings").draws]);
          answers["/api/feeds"] = OFFLINE; await loadFeeds(); out.stale = facts(); out.open = !$("feed-details").hidden;
          answers["/api/feeds"] = { feeds: [{ tool_id: "gooseeye", status: "ONLINE", activity_7d: [0, 1], plugin_settings: [] }] };
          await loadFeeds(); out.back = facts() === out.fresh;
          const field = new El("feed-set-0", "INPUT"); field.closest = sel => sel === "#feed-details" ? $("feed-details") : null;
          field.focus(); press("Escape", field); out.stepped = document.activeElement.id; out.still = !$("feed-details").hidden;
          const title = $("feed-details-title"); title.closest = field.closest; press("Escape", title); out.closed = $("feed-details").hidden;""")
        self.assertEqual((out["focus"], out["stepped"]), ("feed-details-title", "feed-details-title"))
        self.assertNotIn("Out of date.", out["fresh"])
        self.assertIn("Out of date.", out["stale"])
        self.assertIn('data-gw-value="feeds"', out["stale"])
        self.assertTrue(all(out[k] for k in ("same", "open", "back", "still", "closed")), out)

    def test_unknown_module_status_is_said_in_needs_attention(self) -> None:
        out = run_page("out.html = $('attention-body').innerHTML;", "answers['/api/feeds'] = OFFLINE;")
        self.assertIn("Module status is unknown", out["html"])

    def test_late_answer_does_not_replace_newer_data(self) -> None:
        out = run_page("""
          let release;
          answers["/api/events"] = () => new Promise(ok => { release = () => ok({ total: 1, events: [EVENT("old")] }); });
          const first = loadEvents(0); await settle();
          answers["/api/events"] = { total: 1, events: [EVENT("new")] };
          await loadEvents(0);
          release(); await first;
          out.html = $("tbl-events").innerHTML;""")
        self.assertIn('data-gw-value="new"', out["html"])
        self.assertNotIn('data-gw-value="old"', out["html"])

    def test_birdbrain_and_briefs_report_failures(self) -> None:
        out = run_page("""
          answers["/api/birdbrain/summary"] = HTTP(500); answers["/api/briefs"] = GARBAGE; answers["/api/greenbone/snapshot"] = OFFLINE;
          await loadBirdBrain(); await loadPelicanBriefsList();
          out.bb = $("bb-profiles-body").innerHTML; out.hosts = $("bb-kpi-total").textContent; out.drift = notice("drift");
          out.chains = $("pb-chains-body").innerHTML; out.briefs = notice("briefs"); out.gb = $("pb-gb-summary").textContent;""")
        self.assertIn("Not loaded.", out["bb"])
        self.assertEqual((out["hosts"], out["drift"]), ("", ""))   # no false zero, and the drift queue still loaded
        self.assertIn("Not loaded.", out["chains"])
        self.assertIn("invalid JSON", out["briefs"])
        self.assertIn("unknown", out["gb"])

    def test_event_drawer_error_and_late_answer(self) -> None:
        out = run_page("""
          answers["/api/event"] = OFFLINE;
          await openEventDrawer("a"); out.error = $("ev-drawer-body").innerHTML; out.event = drawerEvent;
          answers["/api/intel/dossier"] = HTTP(500);
          gwDossierCache.set("198.51.100.9", { ip: "198.51.100.9" });
          let added = ""; $("dossier-body").insertAdjacentHTML = (where, html) => { added = html; };
          await openDossierDrawer("198.51.100.9"); out.cached = added; out.kept = $("dossier-body").innerHTML;
          await openDossierDrawer("198.51.100.8"); out.missing = $("dossier-body").innerHTML;""")
        self.assertIn('data-gw-value="event-drawer"', out["error"])
        self.assertIsNone(out["event"])
        self.assertIn("Out of date.", out["cached"])
        self.assertIn("dossier-verdict", out["kept"])
        self.assertIn("Error.", out["missing"])


class AutoRefresh(unittest.TestCase):
    def test_off_by_default_then_on_paused_and_hidden(self) -> None:
        out = run_page("""
          const n = () => asked("/api/summary");
          await tick(3600000); out.off = n();
          setAutoRefresh("60"); await tick(1); out.on = n() - out.off;   // the page is an hour old, so at once
          await tick(120000); out.three = n() - out.off;
          toggleAutoPause(); await tick(600000); out.paused = n() - out.off; out.label = $("auto-pause").textContent;
          toggleAutoPause(); await tick(1); out.resumed = n() - out.off;
          document.hidden = true; handlers.visibilitychange.forEach(f => f()); await tick(600000); out.hidden = n() - out.off;
          document.hidden = false; handlers.visibilitychange.forEach(f => f()); await tick(1); out.shown = n() - out.off;
          setAutoRefresh("7"); await tick(600000); out.invalid = n() - out.off; out.saved = stored["gw-auto-refresh"];""")
        self.assertEqual(out["off"], 1)
        self.assertEqual([out[k] for k in ("on", "three", "paused", "resumed", "hidden", "shown", "invalid")], [1, 3, 3, 4, 4, 5, 5])
        self.assertEqual((out["label"], out["saved"]), ("Resume", "0"))

    def test_a_slow_refresh_does_not_overlap(self) -> None:
        out = run_page("""
          setAutoRefresh("30"); answers["/api/summary"] = HANGS;
          const before = asked("/api/summary");
          await tick(31000); await tick(20000);
          handlers.visibilitychange.forEach(f => f()); await tick(5000);
          out.n = asked("/api/summary") - before;""")
        self.assertEqual(out["n"], 1)

    def test_an_unexpected_error_does_not_stop_auto_refresh(self) -> None:
        out = run_page("""
          console.error = () => {};
          const n = () => asked("/api/summary"), info = () => $("refresh-info").textContent;
          setAutoRefresh("30"); const first = n();
          const working = refreshInPlace;
          refreshInPlace = async () => { throw new Error("rejected"); }; await tick(31000); out.info = info();
          out.live = $("gw-live").textContent;
          refreshInPlace = () => { throw new Error("thrown at once"); }; await tick(31000); out.none = n() - first;
          refreshInPlace = working; await tick(31000); out.again = n() - first; out.fine = info();
          await tick(30000); out.more = n() - first;
          const feeds = loadFeeds; loadFeeds = async () => { throw new Error("first load"); };
          await loadAll(); loadFeeds = feeds; const before = n(); await tick(31000); out.afterLoadAll = n() - before;""")
        self.assertIn("stopped unexpectedly", out["info"])
        self.assertIn("unexpected error", out["live"])
        self.assertIn("Last refresh", out["fine"])
        self.assertEqual([out[k] for k in ("none", "again", "more", "afterLoadAll")], [0, 1, 2, 1])

    def test_list_in_use_is_left_alone(self) -> None:
        out = run_page("""
          const changed = { total: 3, events: [EVENT("fresh"), EVENT("a"), EVENT("b")] };
          $("f-q").value = "lap"; await loadEvents(0);
          selectedEventId = "a"; $("f-q").focus();
          await refreshInPlace(); out.same = $("new-data").hidden;
          answers["/api/events"] = changed;
          const old = $("tbl-events").innerHTML;
          await refreshInPlace(); await tick(500);
          out.held = $("tbl-events").innerHTML === old; out.notice = !$("new-data").hidden; out.live = $("gw-live").textContent;
          $("gw-live").textContent = ""; await refreshInPlace(); await tick(500); out.again = $("gw-live").textContent;
          out.query = $("f-q").value; out.focus = document.activeElement.id; out.selected = selectedEventId;
          await loadEvents(currentOffset); out.shown = $("tbl-events").innerHTML.includes('"fresh"'); out.cleared = $("new-data").hidden;""")
        self.assertTrue(out["same"] and out["held"] and out["notice"] and out["shown"] and out["cleared"])
        self.assertIn("New data available", out["live"])
        self.assertEqual(out["again"], "")   # said once, not at every refresh
        self.assertEqual((out["query"], out["focus"], out["selected"]), ("lap", "f-q", "a"))

    def test_idle_list_updates_and_the_page_is_kept(self) -> None:
        out = run_page("""
          answers["/api/events"] = { total: 3, events: [EVENT("fresh")] };
          await refreshInPlace(); out.idle = $("tbl-events").innerHTML.includes('"fresh"');
          answers["/api/events"] = { total: 200, events: [EVENT("p2")] };
          await loadEvents(60); requests.length = 0; await refreshInPlace();
          out.url = requests.find(u => u.startsWith("/api/events"));""")
        self.assertTrue(out["idle"])
        self.assertIn("offset=60", out["url"])

    def test_view_and_filter_buttons_are_not_rebuilt(self) -> None:
        out = run_page("""
          $("f-port").value = "22"; await loadEvents(0);
          const draws = () => [$("view-chips").draws, $("filter-row").draws];
          const first = draws(); await refreshInPlace(); out.same = String(first) === String(draws());
          out.row = $("filter-row").innerHTML;""")
        self.assertTrue(out["same"])
        self.assertIn("Port: 22", out["row"])

    def test_unchanged_options_and_panels_are_not_rebuilt(self) -> None:
        out = run_page("""
          answers["/api/feeds"] = { feeds: [{ tool_id: "gooseeye", status: "ONLINE", event_count: 1 }] };
          await refreshInPlace();
          const draws = () => [$("f-tool").draws, $("module-feeds-strip").draws, $("attention-body").draws];
          const first = draws(); await refreshInPlace(); out.unchanged = String(first) === String(draws());
          $("f-tool").focus(); answers["/api/feeds"].feeds[0].event_count = 2;
          await refreshInPlace(); out.openMenu = $("f-tool").draws === first[0]; out.cards = $("module-feeds-strip").draws > first[1];""")
        self.assertTrue(out["unchanged"] and out["openMenu"] and out["cards"])


class Keyboard(unittest.TestCase):
    def test_views_help_and_pages(self) -> None:
        out = run_page("""
          out.views = ["2", "3", "4", "1", "9"].map(k => { press(k); return gwCurrentView; });
          out.nav = document.activeElement.id;
          press("3"); press("/"); out.search = document.activeElement.id; press("]"); out.bbOffset = currentOffset; press("1");
          press("/"); out.q = document.activeElement.id;
          lastTotalMatched = 100; press("]"); out.next = currentOffset; press("]"); out.end = currentOffset; press("["); out.back = currentOffset;
          press("[", null, { ctrlKey: true, altKey: true, getModifierState: () => true }); press("2", null, { ctrlKey: true }); out.ctrl = gwCurrentView;
          press("?"); out.help = $("gw-help").open; press("2"); out.behindHelp = gwCurrentView;""")
        self.assertEqual(out["views"], ["pelicanbrief", "birdbrain", "flockwatch", "security", "security"])
        self.assertEqual((out["nav"], out["search"], out["q"]), ("nav-btn-security", "bb-search", "f-q"))
        self.assertEqual((out["bbOffset"], out["next"], out["end"], out["back"]), (0, 60, 60, 0))
        self.assertTrue(out["help"])
        self.assertEqual((out["ctrl"], out["behindHelp"]), ("security", "security"))

    def test_typing_and_switching_off(self) -> None:
        out = run_page("""
          for (const k of ["2", "?", "j", "]"]) press(k, $("f-q"));
          out.typing = [gwCurrentView, $("gw-help").open, currentOffset];
          setKeysOn(false); out.saved = stored["gw-single-keys"];
          for (const k of ["2", "?", "j", "/"]) press(k);
          out.off = [gwCurrentView, $("gw-help").open, selectedEventId];
          const row = new El("", "TR"); row.dataset.gwValue = "a"; bySelector["#tbl-events tr.clickable"] = { items: [row] };
          selectedEventId = "a"; press("Enter"); out.enter = row.clicks;
          expandedEventId = "a"; press("Escape"); out.esc = expandedEventId;""")
        self.assertEqual(out["typing"], ["security", False, 0])
        self.assertEqual(out["off"], ["security", False, None])
        self.assertEqual((out["saved"], out["enter"], out["esc"]), ("off", 1, None))

    def test_choice_is_remembered(self) -> None:
        out = run_page("press('2'); out.view = gwCurrentView; out.secs = autoSeconds;",
                       "stored['gw-single-keys'] = 'off'; stored['gw-auto-refresh'] = '300';")
        self.assertEqual((out["view"], out["secs"]), ("security", 300))

    def test_blocked_storage_is_harmless(self) -> None:
        out = run_page("setAutoRefresh('30'); setKeysOn(false); out.secs = autoSeconds; out.keys = keysOn;",
                       "localStorage.getItem = localStorage.setItem = () => { throw new Error('blocked'); };")
        self.assertEqual((out["secs"], out["keys"]), (30, False))

    def test_tab_stays_in_the_drawer_and_focus_returns(self) -> None:
        out = run_page("""
          const [a, b, c] = ["a", "b", "c"].map(n => new El(n, "BUTTON"));
          const tab = (from, shiftKey) => { from.focus(); const e = press("Tab", from, { shiftKey }); return [document.activeElement.id, e.prevented]; };
          out.closed = tab(b, false);
          $("ev-drawer").items = [a, b, c]; expandedEventId = "a";
          out.middle = tab(b, false); out.last = tab(c, false); out.first = tab(a, true); out.outside = tab($("f-q"), false);
          expandedEventId = null;
          const opener = new El("opener", "BUTTON"); opener.focus();
          await openDossierDrawer("198.51.100.9"); out.title = document.activeElement.id;
          press("Escape"); out.returned = document.activeElement.id; out.open = $("dossier-backdrop").classList.contains("open");
          answers["/api/entity"] = { ok: true }; await openEntityView("192.0.2.7");
          out.entity = $("dossier-backdrop").classList.contains("open") && $("dossier-body").innerHTML.includes("Asset Registry");""")
        self.assertEqual(out["closed"], ["b", False])
        self.assertEqual(out["middle"], ["b", False])   # the browser moves on by itself
        self.assertEqual((out["last"], out["first"], out["outside"]), (["a", True], ["c", True], ["a", True]))
        self.assertEqual((out["title"], out["returned"], out["open"]), ("dossier-title", "opener", False))
        self.assertTrue(out["entity"])

    def test_a_tap_shows_the_tooltip_and_still_does_its_job(self) -> None:
        out = run_page("""
          const badge = new El("", "SPAN"); badge.title = "What it means"; badge.closest = sel => sel === "[title]" ? badge : null;
          let stopped = 0; const click = { target: badge, stopPropagation() { stopped++; }, stopImmediatePropagation() { stopped++; }, preventDefault() { stopped++; } };
          const tap = type => { handlers.pointerdown.forEach(f => f({ pointerType: type })); handlers.click.forEach(f => f(click)); };
          $("gw-tip").hidden = true; tap("mouse"); out.mouse = $("gw-tip").hidden;
          tap("touch"); out.tip = $("gw-tip").hidden ? "" : $("gw-tip").textContent; out.stopped = stopped;
          openEventDrawer("a"); out.drawer = $("gw-tip").hidden;""")
        self.assertEqual((out["mouse"], out["tip"], out["stopped"], out["drawer"]), (True, "What it means", 0, True))

    def test_a_clicked_button_gets_the_focus_back(self) -> None:
        """Safari leaves the focus where it was when a button is clicked."""
        out = run_page("""
          const btn = new El("opener", "BUTTON"); btn.dataset = { gwAction: "open-event", gwValue: "a" };
          btn.closest = sel => sel === "[data-gw-action]" ? btn : null;
          $("event-stream-panel").contains = () => false;
          handlers.click.forEach(f => f({ target: btn, stopPropagation() {}, preventDefault() {} })); await settle(); out.open = expandedEventId;
          closeEventDrawer(); out.focus = document.activeElement.id;""")
        self.assertEqual((out["open"], out["focus"]), ("a", "opener"))

    def test_escape_closes_the_open_menu(self) -> None:
        out = run_page("""
          const btn = document.querySelector('[data-gw-action="menu"][data-gw-value="columns-panel"]');
          btn.dataset.gwValue = "columns-panel"; $("columns-panel").hidden = true;
          bySelector['[data-gw-action="menu"]'] = { items: [btn] };
          toggleMenu(btn); out.open = !$("columns-panel").hidden;
          const box = new El("box", "INPUT"); box.closest = sel => sel === ".stream-menu" ? $("columns-panel") : null;
          selectedEventId = "a"; press("Escape", box);
          out.closed = $("columns-panel").hidden; out.focus = document.activeElement === btn;
          out.expanded = btn.attrs["aria-expanded"]; out.selected = selectedEventId;""")
        self.assertTrue(out["open"] and out["closed"] and out["focus"])
        self.assertEqual((out["expanded"], out["selected"]), ("false", "a"))   # one Esc, one step


class PageCheck(HTMLParser):
    """Collect the tags of the static page (the script's own HTML strings are not parsed)."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.feed(PAGE)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.tags.append((tag, dict(attrs)))


class PageMarkup(unittest.TestCase):
    def setUp(self) -> None:
        self.tags = PageCheck().tags
        self.ids = {a["id"]: (t, a) for t, a in self.tags if "id" in a}

    def test_table_headers_have_a_scope(self) -> None:
        heads = [a for t, a in self.tags if t == "th"]
        self.assertGreater(len(heads), 50)
        self.assertTrue(all(a.get("scope") == "col" for a in heads))

    def test_dialogs_are_labelled(self) -> None:
        for ident in ("ev-drawer", "dossier-backdrop", "gw-help"):
            tag, attrs = self.ids[ident]
            self.assertTrue(tag == "dialog" or attrs.get("role") == "dialog", ident)
            self.assertIn(attrs["aria-labelledby"], self.ids)
        for ident in ("ev-drawer-title", "dossier-title"):   # they receive focus when a drawer opens
            self.assertEqual(self.ids[ident][1]["tabindex"], "-1")

    def test_live_region_skip_link_and_main(self) -> None:
        self.assertEqual(self.ids["gw-live"][1]["aria-live"], "polite")
        self.assertEqual(self.ids["gw-main"][0], "main")
        first_link = next(a for t, a in self.tags if t in ("a", "button"))
        self.assertEqual(first_link["href"], "#gw-main")

    def test_filters_have_names(self) -> None:
        for ident in ("f-q", "f-tool", "f-kind", "f-risk", "f-vlan", "f-port", "f-range", "bb-search"):
            self.assertTrue(self.ids[ident][1].get("aria-label"), ident)

    def test_every_panel_exists_in_the_page(self) -> None:
        out = run_page("for (const k in GW_PANELS) out[k] = GW_PANELS[k].bodies;")
        for key, bodies in out.items():
            for ident in bodies:
                self.assertIn(ident, self.ids, key)

    def test_reduced_motion_is_respected(self) -> None:
        self.assertIn("prefers-reduced-motion: reduce) {\n    *", PAGE)


if __name__ == "__main__":
    unittest.main()
