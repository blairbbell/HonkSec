#!/usr/bin/env python3
"""
===============================================================================
File: test_tables_and_views.py
Project: HonkSec / GooseWatch web tests
Purpose:
  Sorting, columns, saved views, and export of the event stream:
    - every sort field of /api/events and /api/incidents in both directions, with missing
      values last, no overlap between pages, and HTTP 400 for anything unknown;
    - the reply without sort= is ordered as before;
    - the export follows the filters, sort, and row limit, and is safe to open in a spreadsheet;
    - the page's JavaScript (run in Node with a small stand-in for the browser): column
      rendering, view round trip, URL before default view, import checks, damaged or
      unavailable storage, and removable filters.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only.

Usage:
  python3 goosewatch/tests/test_tables_and_views.py
===============================================================================
"""
from __future__ import annotations

import csv
import importlib.util
import io
import json
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)
MINUTE = 60 * 1000


class ServerCase(unittest.TestCase):
    """A temporary database and a way to send GET requests to the handler without a network."""

    def setUp(self) -> None:
        """Start each test with an empty database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "events.db")
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(self.conn)
        patcher = mock.patch.object(gw, "DB_PATH", self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = int(time.time() * 1000)

    def add(self, event_id: str, age_min: float = 1, **extra) -> None:
        """Store one low-risk event of the given age in minutes."""
        row = {"event_id": event_id, "ts_ms": int(self.now - age_min * MINUTE), "kind": "flow", "source_api": "t",
               "source_tool": "unifi", "title": "Demo", "src_ip": "192.0.2.7", "dst_ip": "192.0.2.1", "dst_port": 80,
               "risk_code": 1, "risk_label": "LOW", "flags_mask": 0, "flags_csv": "none", "actionable": 0,
               "raw_json": "{}", "ingested_at": 0, **extra}
        with self.conn:
            self.conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                              list(row.values()))

    def get(self, path: str, **query) -> tuple[int, dict, bytes]:
        """Send one GET request through do_GET(). Returns (status, headers, body)."""
        handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        handler.path = path + "?" + urllib.parse.urlencode(query)
        handler.wfile = io.BytesIO()
        status: list[int] = []
        headers: dict[str, str] = {}
        handler.send_response = lambda code, message=None: status.append(int(code))
        handler.send_header = lambda name, value: headers.__setitem__(name, value)
        handler.end_headers = lambda: None
        handler.do_GET()
        return status[-1], headers, handler.wfile.getvalue()

    def ids(self, **query) -> list[str]:
        """Event ids of /api/events in reply order."""
        status, _, body = self.get("/api/events", **query)
        self.assertEqual(status, 200)
        return [e["event_id"] for e in json.loads(body)["events"]]


class Sorting(ServerCase):
    def test_each_event_field_in_both_directions(self) -> None:
        self.add("a", 3, risk_code=2, source_tool="gooseeye", src_name="beta", dst_ip="192.0.2.10", dst_port=443)
        self.add("b", 1, risk_code=0, source_tool="unifi", src_ip="192.0.2.9", dst_ip="192.0.2.9", dst_port=22)
        self.add("c", 2, risk_code=4, source_tool="goosetrap", src_name="Alpha", dst_ip="198.51.100.1", dst_port=8080)
        # Addresses sort by number and before names; names ignore case.
        for field, ascending in {"time": "acb", "risk": "bac", "tool": "acb", "source": "bca",
                                 "target": "bac", "port": "bac"}.items():
            self.assertEqual("".join(self.ids(sort=field, dir="asc")), ascending, field)
            self.assertEqual("".join(self.ids(sort=field, dir="desc")), ascending[::-1], field)
            self.assertEqual(self.ids(sort=field), self.ids(sort=field, dir="desc"), field)

    def test_missing_values_go_last_in_both_directions(self) -> None:
        self.add("low", 1, src_ip="192.0.2.2", dst_ip="192.0.2.2", dst_port=22)
        self.add("high", 2, src_ip="192.0.2.3", dst_ip="192.0.2.3", dst_port=23)
        self.add("empty", 3, src_ip="", dst_ip="", dst_port=0)
        self.add("null", 4, src_ip=None, dst_ip=None, dst_port=None)
        for field in ("source", "target", "port"):
            self.assertEqual(self.ids(sort=field, dir="asc"), ["low", "high", "empty", "null"], field)
            self.assertEqual(self.ids(sort=field, dir="desc"), ["high", "low", "empty", "null"], field)

    def test_equal_values_do_not_overlap_between_pages(self) -> None:
        for i in range(25):
            self.add(f"e{i:02d}", 5)  # same time and same values throughout
        for query in [{}] + [{"sort": f, "dir": d} for f in gw.EVENT_SORT_SQL for d in ("asc", "desc")]:
            pages = [self.ids(limit=4, offset=o, **query) for o in range(0, 25, 4)]
            self.assertEqual(sorted(sum(pages, [])), [f"e{i:02d}" for i in range(25)], query)

    def test_sorting_covers_all_matches_before_paging(self) -> None:
        for i in range(10):
            self.add(f"e{i}", i, dst_port=100 + i)
        self.assertEqual(self.ids(sort="port", dir="desc", limit=2), ["e9", "e8"])
        self.assertEqual(self.ids(sort="port", dir="desc", limit=2, port=103), ["e3"])

    def test_no_sort_keeps_the_newest_first(self) -> None:
        for i in (2, 0, 1):
            self.add(f"e{i}", i)
        self.assertEqual(self.ids(), ["e0", "e1", "e2"])
        self.assertEqual(gw.event_order({}), "e.ts_ms DESC")

    def test_odd_ingest_times_do_not_break_the_list(self) -> None:
        seconds = 1_700_000_000
        for i, value in enumerate((seconds, seconds * 1000, 0, "text", 10**18, -5)):
            self.add(f"e{i}", i, ingested_at=value)
        got = [e["ingested_local"] for e in json.loads(self.get("/api/events")[2])["events"]]
        self.assertEqual(got, [gw.format_ts_local(seconds * 1000)] * 2 + [""] * 4)

    def test_unknown_sort_input_is_rejected_before_sql(self) -> None:
        self.add("a")
        for path in ("/api/events", "/api/incidents", "/api/events/export"):
            for query in ({"sort": "raw_json"}, {"sort": "ts_ms; DROP TABLE events"}, {"sort": "risk,port"},
                          {"dir": "sideways"}, {"dir": "desc--"}):
                with mock.patch.object(gw, "event_filters", side_effect=AssertionError("reached the query")):
                    status, _, body = self.get(path, **query)
                self.assertEqual(status, 400, (path, query))
                self.assertIn("unknown sort", json.loads(body)["error"])
                self.assertNotIn("DROP", body.decode())

    def test_each_incident_field_in_both_directions(self) -> None:
        # source: events, ports, targets, minutes, newest age, risk
        for source, hits, ports, targets, minutes, age, risk in (
                (1, 3, 1, 2, 20, 100, 4), (2, 5, 2, 3, 8, 10, 0), (3, 4, 4, 1, 12, 50, 2)):
            for n in range(hits):
                self.add(f"s{source}-{n}", age + minutes * n / (hits - 1), src_ip=f"192.0.2.{source}", risk_code=risk,
                         dst_port=20 + n % ports, dst_ip=f"198.51.100.{n % targets}")

        def order(**query) -> str:
            found = json.loads(self.get("/api/incidents", **query)[2])["incidents"]
            return "".join(i["src_ip"][-1] for i in found)
        for field, ascending in {"priority": "231", "last_seen": "132", "hits": "132", "ports": "123",
                                 "targets": "312", "duration": "231"}.items():
            self.assertEqual(order(sort=field, dir="asc"), ascending, field)
            self.assertEqual(order(sort=field), ascending[::-1], field)
        self.assertEqual(order(), "132")
        self.assertEqual(order(sort="ports", dir="desc", limit=1, offset=1), "2")

    def test_equal_incidents_keep_the_default_order(self) -> None:
        for n in range(1, 6):
            self.add(f"e{n}", n, src_ip=f"192.0.2.{n}")
        for direction in ("asc", "desc"):
            pages = [json.loads(self.get("/api/incidents", sort="hits", dir=direction, limit=2, offset=o)[2])["incidents"]
                     for o in (0, 2, 4)]
            self.assertEqual([i["src_ip"][-1] for i in sum(pages, [])], list("12345"))


class Export(ServerCase):
    def rows(self, **query) -> list[dict]:
        """Rows of the CSV export."""
        status, headers, body = self.get("/api/events/export", **query)
        self.assertEqual((status, headers["Content-Type"]), (200, "text/csv; charset=utf-8"))
        return list(csv.DictReader(io.StringIO(body.decode("utf-8"), newline="")))

    def test_filters_sort_and_both_formats(self) -> None:
        self.add("a", 1, dst_port=80)
        self.add("b", 2, dst_port=22)
        self.add("noise", 3, known_noise=1)
        self.add("plugin", 4, source_tool="gooseeye")
        query = {"source_tool": "unifi", "sort": "port", "dir": "asc"}
        self.assertEqual([r["event_id"] for r in self.rows(**query)], ["b", "a"])
        reply = json.loads(self.get("/api/events/export", format="json", **query)[2])
        self.assertEqual([e["event_id"] for e in reply["events"]], ["b", "a"])
        self.assertEqual((reply["total_matching"], reply["exported"], reply["truncated"]), (2, 2, False))
        self.assertNotIn("raw_json", reply["events"][0])

    def test_row_limit_is_applied_and_stated(self) -> None:
        self.assertEqual(gw.EXPORT_MAX_EVENTS, 1000)
        for i in range(5):
            self.add(f"e{i}", i)
        with mock.patch.object(gw, "EXPORT_MAX_EVENTS", 3):
            self.assertEqual([r["event_id"] for r in self.rows(limit=500)], ["e0", "e1", "e2"])
            _, headers, body = self.get("/api/events/export", format="json")
        self.assertEqual([headers[h] for h in ("X-Total-Matching", "X-Exported", "X-Export-Limit")], ["5", "3", "3"])
        self.assertEqual((json.loads(body)["limit"], json.loads(body)["truncated"]), (3, True))
        self.assertRegex(headers["Content-Disposition"], r'^attachment; filename="goosewatch-events-[\d-]+\.json"$')

    def test_formula_text_is_neutralized_in_csv_only(self) -> None:
        for i, text in enumerate(('=HYPERLINK("http://192.0.2.1")', "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", "\n=1", "  =1", "\uff1d1")):
            self.add(f"bad{i}", i, title=text)
            self.assertEqual(self.rows()[i]["title"], "'" + text)
        self.assertEqual(json.loads(self.get("/api/events/export", format="json")[2])["events"][1]["title"], "+1")
        self.assertEqual([gw.csv_cell(v) for v in ("a=b", "192.0.2.1", "", None, -5)], ["a=b", "192.0.2.1", "", None, -5])

    def test_text_cannot_open_another_cell(self) -> None:
        self.add("a", title='x";=1\n,"=2')
        self.assertEqual(self.rows()[0]["title"], 'x";=1\n,"=2')
        self.assertIn(b'"x"";=1\n,""=2"', self.get("/api/events/export")[2])

    def test_empty_result_and_unknown_format(self) -> None:
        self.assertEqual(self.rows(), [])
        self.assertIn(b'"event_id","time_local"', self.get("/api/events/export")[2])
        self.assertEqual(self.get("/api/events/export", format="xlsx")[0], 400)


# A stand-in for the parts of the browser that the page's view code uses.
BROWSER = r"""
const assert = require("node:assert");
const elements = {};
function element(id) {
  return elements[id] = elements[id] || {
    id, value: "", checked: false, hidden: true, innerHTML: "", textContent: "", dataset: {}, options: [],
    get selectedIndex() { return this.options.findIndex(o => o.value === this.value); },
    add(o) { this.options.push(o); }, classList: { toggle() {} }, setAttribute() {}, addEventListener() {},
  };
}
function Option(text, value) { return { textContent: text, value }; }
const chips = CHIPS.map(name => ({ dataset: { chip: name }, textContent: name, setAttribute() {}, addEventListener() {} }));
for (const [id, values] of Object.entries(SELECTS)) {
  Object.assign(element(id), { tagName: "SELECT", options: values.map(v => Option(v, v)) });
}
const document = {
  activeElement: null, body: element("body"), getElementById: element, addEventListener() {},
  querySelectorAll: q => q === "[data-chip]" ? chips : [],
  querySelector: q => chips.find(c => q === '[data-chip="' + c.dataset.chip + '"]') || null,
};
const location = { pathname: "/", search: "", hash: "" };
const history = { replaceState(a, b, url) { location.search = url.includes("?") ? url.slice(url.indexOf("?")).split("#")[0] : ""; } };
const stored = {};
let storage = "ok";   // ok, full or blocked
Object.defineProperty(globalThis, "localStorage", { configurable: true, get() {
  if (storage === "blocked") throw new Error("SecurityError");
  return {
    getItem: k => k in stored ? stored[k] : null,
    setItem(k, v) { if (storage === "full") throw new Error("QuotaExceededError"); stored[k] = v; },
  };
} });
let activeTool = "all", loads = 0, expandedEventId = null;
function loadEvents() { loads++; saveViewToUrl(); }
function loadAll() { loads++; saveViewToUrl(); }
function selectTool(t) { activeTool = t; loadAll(); }
function renderFeedActiveState() {}
const gwDossierIps = new Set();
/** Forget everything but storage, and open the page at an address. */
function open(search) {
  location.search = search; viewStorageOff = false; viewStore = { default: "", views: [] }; showNotice("");
  readViewFromUrl(); saveViewToUrl();
}
const notice = () => element("view-notice").textContent;
const set = (id, v) => { element(id).value = v; };
const EVENT = { event_id: "e1", ts_local: "T", risk_label: "LOW", risk_code: 1, source_tool: "unifi", kind: "flow", src_ip: "192.0.2.7",
  dst_ip: "192.0.2.1", dst_port: 80, protocol: "TCP", dst_vlan: 30, title: "Demo", flags_csv: "none", known_noise: 1, noise_reason: "rule:1 (demo)",
  ingested_local: "I", crowdsec_blocked: 0 };
const cells = html => (html.match(/<td/g) || []).length;
"""


def page_section(start: str, end: str) -> str:
    """Return the page's JavaScript from one marker up to another."""
    return start + gw.INDEX_HTML.split(start, 1)[1].split(end, 1)[0]


def run_js(checks: str) -> None:
    """Run assertions against the page's own view and table code in Node."""
    page = gw.INDEX_HTML
    selects = {i: re.findall(r'<option value="([^"]*)"', body)
               for i, body in re.findall(r'<select id="(f-\w+)"[^>]*>(.*?)</select>', page, re.S)}
    functions = [page_section(f"function {name}(", "\n}\n") + "\n}\n" for name in
                 ("esc", "toolBadgeHtml", "flagBadges", "renderSparklineSvg", "attAgo", "durationText",
                  "incidentSourceCell", "incidentPortsCell", "incidentRowHtml", "resetFilters",
                  "setHtml", "controlKey", "focusOn", "rowButton")]
    script = "\n".join([
        f"const CHIPS = {json.dumps(re.findall(r'data-chip=.(\w+).', page))}, SELECTS = {json.dumps(selects)};",
        BROWSER,
        page_section("const activeChips = new Set();", "document.querySelectorAll(\"[data-chip]\").forEach(b => b.addEventListener"),
        page_section("/** Badges of the last default column", "async function loadEvents("),
        page_section("const FLAG_INFO = {", "/** Readable badges"),
        *functions, checks,
    ])
    result = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise AssertionError(result.stderr[-3000:])


class Page(unittest.TestCase):
    def test_page_and_api_agree(self) -> None:
        run_js(f"""
          const fields = t => COLUMNS[t].flatMap(c => Object.keys(c.sorts || {{}})).sort();
          assert.deepEqual(fields("events"), {json.dumps(sorted(gw.EVENT_SORT_SQL))});
          assert.deepEqual(fields("incidents"), {json.dumps(sorted(gw.INCIDENT_SORT_KEYS))});
          for (const v of PRESET_VIEWS) assert.equal(checkView(v).problem, "", v.name);
          for (const v of PRESET_VIEWS) assert.deepEqual(checkView(v).view, v);
        """)

    def test_columns_render_in_order_everywhere(self) -> None:
        run_js("""
          open("");
          assert.deepEqual(visibleColumns.events, ["time", "risk", "kind", "source", "target", "what", "flags"]);
          assert.equal(visibleColumns.incidents.length, 8);
          assert.equal(cells(eventRowHtml(EVENT)), 7);
          open("?cols=noise,time,nonsense,time,ingested&inc_cols=hits,tools");
          assert.deepEqual(visibleColumns.events, ["noise", "time", "ingested", "what"]);   // the description comes back
          const row = eventRowHtml(EVENT);
          assert.equal(cells(row), 4);
          assert.ok(row.indexOf("rule:1 (demo)") < row.indexOf(">T<") && row.indexOf(">T<") < row.indexOf(">I<"));
          assert.equal((element("events-head").innerHTML.match(/<th /g) || []).length, 4);
          const incident = { group: "src_ip=192.0.2.7", first_ms: 0, last_ms: 1, hits: 2, tools: ["unifi"], priority: 1, max_risk: 1, title: "Demo", ports: [] };
          assert.equal(cells(incidentRowHtml(incident)), 3);
          open("?cols=zzz"); assert.deepEqual(visibleColumns.events, defaultColumns("events"));
          open("?cols=what,trend&inc_cols=what,trend");
          const trend = { days: [0, 0, 0, 0, 0, 1, 4], hits_7d: 5, direction: "rising", in_place: false };
          assert.ok(eventRowHtml({ ...EVENT, trend }).includes("rising") && incidentRowHtml({ ...incident, trend }).includes("rising"));
          assert.equal(cells(eventRowHtml(EVENT)), 2);                       // no trend in the reply still fills the cell
          assert.ok(element("events-head").innerHTML.includes('title="Events of the same type'));
        """)
        # Rows that span the table must follow the number of visible columns.
        page = gw.INDEX_HTML
        line = next(ln for ln in page.splitlines() if '<table class="ev-compact"' in ln and "colspan" in ln)
        self.assertIn("visibleColumns.incidents.length", line)
        # stateInside() draws the empty and error rows, and counts the header cells.
        self.assertIn('querySelectorAll("thead th").length', page_section("function stateInside(", "\n}\n"))

    def test_hostile_text_is_escaped_in_every_column(self) -> None:
        run_js("""
          open("");
          const bad = '<img src=x onerror="1">';
          const ev = Object.fromEntries(Object.keys(EVENT).map(k => [k, bad]));
          visibleColumns.events = COLUMNS.events.map(c => c.id);
          assert.ok(!eventRowHtml({ ...ev, crowdsec_blocked: 1, crowdsec_reason: bad, dst_network: bad }).includes("<img"));
          viewStore.views = [{ name: bad, params: { q: bad } }];
          renderViews();
          assert.ok(!element("view-list").innerHTML.includes("<img") && !element("view-chips").innerHTML.includes("<img"));
          set("f-q", bad); renderFilterRow();
          assert.ok(!element("filter-row").innerHTML.includes("<img"));
        """)

    def test_sort_and_columns_change_and_survive_a_reload(self) -> None:
        run_js("""
          open("");
          assert.equal(location.search, "");
          sortBy("time"); assert.equal(sorts.events, "time:asc");
          sortBy("time"); assert.equal(location.search, "");                 // back to the default
          sortBy("source"); assert.equal(location.search, "?sort=source:asc");
          visibleColumns.events = ["what", "time"]; incidentView = true;
          sortBy("hits"); saveViewToUrl();
          const url = location.search;
          assert.equal(streamParams("incidents").get("sort") + streamParams("incidents").get("dir"), "hitsdesc");
          open(url);
          assert.equal(location.search, url);
          assert.deepEqual([sorts.events, sorts.incidents, visibleColumns.events], ["source:asc", "hits:desc", ["what", "time"]]);
          assert.ok(element("incidents-head").innerHTML.includes('aria-sort="descending"'));
          open("?sort=raw_json:asc&inc_sort=hits"); assert.deepEqual(sorts, DEFAULT_SORT);
        """)

    def test_view_round_trip(self) -> None:
        run_js("""
          const url = "?source_tool=gooseeye&q=demo&kind=recon&risk=3&vlan=20&port=22&range=24h&hide_noise=0&crowdsec_only=1&rollup=1"
            + "&only=honeypot,port_sweep&src=192.0.2.7&dst=192.0.2.1&dst_vlan=30&group=src_ip%3D192.0.2.7&since=1000&until=2000&approx=1&view=incidents&sort=port:asc&cols=what,time&inc_sort=hits:asc&inc_cols=what,hits&density=compact";
          open(url);
          assert.ok(saveNewView("  Mine  "));
          const want = viewStore.views[0].params;
          assert.deepEqual(Object.keys(want).sort(), Object.keys(VIEW_RULES).sort());
          assert.deepEqual(checkView(viewStore.views[0]), { view: viewStore.views[0], ignored: [], problem: "" });
          open("");
          assert.equal(viewStore.views[0].name, "Mine");
          assert.ok(!isViewOnScreen(viewStore.views[0]));
          applyView(findView("mine"));
          assert.deepEqual(screenParams(), want);
          assert.ok(isViewOnScreen(viewStore.views[0]));
          applyView(PRESET_VIEWS[0]);                                        // leaves nothing of the previous view behind
          assert.deepEqual(screenParams(), { range: "24h", only: "actionable", density: "compact" });
        """)

    def test_manage_views(self) -> None:
        run_js("""
          open("?risk=4");
          assert.ok(saveNewView("A"));
          assert.ok(!saveNewView("a") && notice().includes("already"));
          assert.ok(!saveNewView("honeypot incidents") && !saveNewView("   "));
          viewAction("copy", "A"); viewAction("copy", "A"); viewAction("copy", "Suppressed events");
          assert.deepEqual(viewStore.views.map(v => v.name), ["A", "A (2)", "A (3)", "Suppressed events (2)"]);
          viewAction("default", "A");
          assert.ok(!renameView("A", "A (2)"));
          assert.ok(renameView("A", "B"));
          assert.equal(viewStore.default, "B");
          set("f-risk", "3"); viewAction("update", "B");
          assert.equal(findView("B").params.risk, "3");
          const button = { dataset: {}, setAttribute() {} };
          viewAction("delete", "B", button); assert.ok(findView("B"));      // the first click only asks
          viewAction("delete", "B", button); assert.ok(!findView("B"));
          assert.equal(viewStore.default, "");
          viewStore.views = [];
          stored[VIEWS_KEY] = JSON.stringify({ views: Array.from({ length: MAX_VIEWS }, (_, i) => ({ name: "v" + i, params: {} })) });
          assert.ok(!saveNewView("one too many") && notice().includes("limit"));
        """)

    def test_url_comes_before_the_default_view(self) -> None:
        run_js("""
          open("?risk=4"); saveNewView("Critical"); viewAction("default", "Critical");
          open(""); assert.equal(element("f-risk").value, "4");
          open("?range=24h"); assert.equal(element("f-risk").value, "all");
          open("?unrelated=1"); assert.equal(element("f-risk").value, "4");
          // Clearing the filters must also survive a reload, although nothing else is left to put in the address.
          resetFilters(); assert.equal(location.search, "?view=events");
          open(location.search); assert.equal(element("f-risk").value, "all");
        """)

    def test_import_checks(self) -> None:
        run_js("""
          open("");
          const file = (views, extra) => JSON.stringify({ type: VIEWS_FILE_TYPE, version: 1, views, ...extra });
          const load = text => { const store = { default: "", views: [] }; return [importViews(text, store), store.views]; };
          for (const bad of ["{oops", "[]", "null", "{}", file("x"), file([], { type: "other" }), file([], { version: 2 })]) {
            assert.ok(load(bad)[0].error, bad);
          }
          let [reply, views] = load(file([{ name: "ok", params: { risk: "4", colour: "red" }, owner: "x" }, { name: "OK", params: {} }], { note: 1 }));
          assert.deepEqual(views, [{ name: "ok", params: { risk: "4" } }, { name: "OK (2)", params: {} }]);
          assert.ok(["note", "colour", "owner"].every(f => reply.ok.includes(f)), reply.ok);
          // A bad value rejects the view, because dropping a filter would show more than intended.
          for (const params of [{ port: "99999" }, { port: 22 }, { sort: "raw_json:asc" }, { only: "honeypot,zzz" }, { src: "<b>" }, { kind: "zzz" }, { q: "x".repeat(201) }, null, []]) {
            assert.ok(load(file([{ name: "bad", params }]))[0].error.includes("Skipped 1"), JSON.stringify(params));
          }
          [reply, views] = load('{"type":"goosewatch-saved-views","version":1,"views":[{"name":"p","params":{"__proto__":"x","constructor":"y"}}]}');
          assert.deepEqual(views, [{ name: "p", params: {} }]);
          [reply, views] = load(file(Array.from({ length: 60 }, () => ({ name: "n".repeat(99), params: {} }))));
          assert.equal(views.length, MAX_VIEWS);
          assert.equal(new Set(views.map(v => v.name)).size, MAX_VIEWS);
          assert.ok(views.every(v => v.name.length <= MAX_VIEW_NAME) && reply.ok.includes("Skipped 10"));
        """)
        # The size is checked before the file is read.
        body = page_section('document.getElementById("view-import-file").addEventListener', "\n});")
        self.assertLess(body.index("file.size > MAX_VIEWS_FILE"), body.index("file.text()"))

    def test_damaged_or_unavailable_storage(self) -> None:
        run_js("""
          for (const bad of ["{oops", "[]", '{"views": 5}', "null"]) {
            stored[VIEWS_KEY] = bad;
            open("?risk=4");
            assert.equal(element("f-risk").value, "4");
            assert.ok(notice().includes("damaged"), bad);
          }
          assert.ok(saveNewView("fresh start"));
          stored[VIEWS_KEY] = '{"default":"gone","views":[{"name":"good","params":{}},{"name":"bad","params":{"port":"x"}},7]}';
          open(""); assert.deepEqual(viewStore, { default: "", views: [{ name: "good", params: {} }] });
          for (const mode of ["full", "blocked"]) {
            storage = mode;
            open("");
            assert.equal(notice().includes("blocks storage"), mode === "blocked");
            assert.ok(saveNewView("kept " + mode) && notice().includes("did not store"));
            assert.ok(saveNewView("second " + mode));
            assert.ok(findView("kept " + mode) && findView("second " + mode));
            toggleDensity(); assert.ok(notice().includes("row density"));
          }
        """)

    def test_every_filter_is_listed_and_removable(self) -> None:
        run_js("""
          const url = "?source_tool=gooseeye&q=demo&kind=recon&risk=3&vlan=20&port=22&range=24h&hide_noise=0&crowdsec_only=1&rollup=1&only=honeypot&src=192.0.2.7&dst=192.0.2.1&dst_vlan=30";
          open(url);
          assert.equal(activeFilters().length, 14);
          for (let left = activeFilters().length; left; left--) {
            assert.equal(activeFilters().length, left);
            const before = loads;
            removeFilter(activeFilters()[0][0]);
            assert.equal(loads, before + 1);
          }
          assert.equal(location.search, "");
          assert.ok(element("filter-row").hidden);
          open(url + "&sort=port:asc"); resetFilters();
          assert.deepEqual(activeFilters(), []);
          assert.equal(sorts.events, "port:asc");                            // clearing filters keeps the sort
        """)


    def test_time_window_is_one_filter_and_an_open_event_stays_in_the_address(self) -> None:
        run_js("""
          const burst = "?group=src_ip%3D192.0.2.7&since=1000&until=2000";
          open(burst);
          assert.equal(activeFilters().length, 1);
          assert.ok(activeFilters()[0][1].startsWith("Burst from 192.0.2.7: "));
          removeFilter("window");
          assert.deepEqual([activeFilters().length, location.search], [0, ""]);
          open("?since=1000&until=2000&approx=1");
          assert.ok(activeFilters()[0][1].startsWith("Approximate match: "));
          open("?since=x"); assert.deepEqual(activeFilters(), []);
          assert.ok(checkView({ name: "x", params: { group: "raw_json=1" } }).problem);
          expandedEventId = "e1";
          open(burst + "&event=e1");
          assert.ok(new URLSearchParams(location.search).get("event") === "e1" && !("event" in screenParams()));
        """)

    def check_invalid_filter_cannot_be_saved(self, field: str, value: str, valid: str, message: str) -> None:
        '''Check that saving and replacing refuse an invalid filter and preserve existing data.'''
        run_js(f"""
          open("?risk=4");
          assert.ok(saveNewView("Existing"));
          const before = stored[VIEWS_KEY];
          const memory = JSON.stringify(viewStore);
          const valid = {json.dumps(valid)}, invalid = {json.dumps(value)};
          const field = {json.dumps(field)}, message = {json.dumps(message)};

          set(field, invalid);
          assert.equal(saveNewView("Rejected"), false);
          assert.ok(notice().includes("View not saved") && notice().includes(message), notice());
          assert.equal(stored[VIEWS_KEY], before);
          assert.equal(JSON.stringify(viewStore), memory);

          viewAction("update", "Existing");
          assert.ok(notice().includes("View not saved") && notice().includes(message), notice());
          assert.equal(stored[VIEWS_KEY], before);
          assert.equal(JSON.stringify(viewStore), memory);
          open("");
          assert.deepEqual(viewStore.views.map(v => v.name), ["Existing"]);
          assert.equal(findView("Existing").params.risk, "4");

          // The inclusive boundary remains valid for both saving and replacing.
          set(field, valid);
          assert.ok(saveNewView("Boundary"));
          viewAction("update", "Existing");
          open("");
          assert.ok(findView("Boundary"));
          assert.equal(findView("Existing").params[field === "f-q" ? "q" : "port"], valid);
        """)

    def test_long_search_cannot_be_saved_or_replace_a_view(self) -> None:
        '''A 201-character search is refused; a 200-character search survives reloading.'''
        self.check_invalid_filter_cannot_be_saved("f-q", "a" * 201, "a" * 200, "200 characters")
        self.assertRegex(gw.INDEX_HTML, r'<input id="f-q"[^>]*maxlength="200"')

    def test_invalid_port_cannot_be_saved_or_replace_a_view(self) -> None:
        '''Out-of-range and nonnumeric ports are refused; the highest valid port survives reloading.'''
        for value in ("65536", "-1", "22.5"):
            with self.subTest(value=value):
                self.check_invalid_filter_cannot_be_saved("f-port", value, "65535", "destination port")

    def test_invalid_filters_preserve_the_default_view(self) -> None:
        '''Refused saves and replacements leave the default view intact after reloading.'''
        run_js("""
          open("?risk=4"); saveNewView("Critical"); viewAction("default", "Critical");
          for (const [field, value] of [["f-q", "a".repeat(201)], ["f-port", "65536"]]) {
            open("");
            set(field, value);
            const before = stored[VIEWS_KEY];
            assert.equal(saveNewView("New default"), false);
            viewAction("update", "Critical");
            assert.equal(stored[VIEWS_KEY], before);
            open("");
            assert.equal(viewStore.default, "Critical");
            assert.equal(element("f-risk").value, "4");
            assert.equal(element("f-q").value, "");
          }
          // A later valid save must not remove the existing default either.
          set("f-port", "65535");
          assert.ok(saveNewView("Valid"));
          open("");
          assert.equal(viewStore.default, "Critical");
        """)

    def test_legacy_invalid_default_is_reported_and_retained(self) -> None:
        '''An invalid default saved by an earlier version is reported and not deleted by later saves.'''
        run_js("""
          const legacy = { name: "Legacy", params: { port: "65536" } };
          stored[VIEWS_KEY] = JSON.stringify({ version: 1, default: "Legacy", views: [legacy] });
          open("");
          assert.ok(notice().includes('default view "Legacy"'), notice());
          assert.ok(saveNewView("Other"));
          assert.deepEqual(JSON.parse(stored[VIEWS_KEY]).unreadable, [legacy]);
          assert.equal(JSON.parse(stored[VIEWS_KEY]).default, "Legacy");
          open("");
          assert.ok(notice().includes('default view "Legacy"'), notice());
          // Choosing a usable default is an explicit replacement.
          viewAction("default", "Other");
          open("");
          assert.equal(viewStore.default, "Other");
          assert.deepEqual(JSON.parse(stored[VIEWS_KEY]).unreadable, [legacy]);
        """)


if __name__ == "__main__":
    unittest.main()
