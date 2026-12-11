#!/usr/bin/env python3
"""
Feature extraction for the frozen detection rules (rules_FROZEN_v6.md, SHA-256 80a3899b...abae).

Reads one exported Chromium profile (and, when the HTTP cache lives elsewhere, its cache folder)
and prints features F1-F12 plus the class given by the frozen decision procedure.
It never writes to the evidence: every database is copied to a temporary folder first.

Usage:
  python3 -I extract_features.py --profile <profile dir> [--cache <dir holding Cache_Data>]
                                 [--reference <report_text.txt>] [--json out.json]
"""
import argparse, collections, datetime, difflib, hashlib, json, os, re, shutil, sqlite3
import statistics, struct, sys, tempfile, urllib.parse

ADDR_BAR, FROM_API = 0x02000000, 0x08000000
TYPED = 1
SESSION_TOTAL_DURATION = "4F47AC1641163C54"  # first 8 bytes of MD5("Session.TotalDuration")
BANNER_COOKIES = ("centralnotice_hide_fundraising", "hideWikipediaPortalBanner", "minimizeWikipediaPortalBanner")


# ---------------------------------------------------------------- helpers
def copy_db(path):
    d = tempfile.mkdtemp()
    q = os.path.join(d, "db")
    shutil.copy(path, q)
    for ext in ("-wal", "-shm", "-journal"):
        if os.path.exists(path + ext):
            shutil.copy(path + ext, q + ext)
    return sqlite3.connect(q)


def chrome_time(us):
    try:
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=us)).isoformat() + "Z"
    except Exception:
        return None


# ---------------------------------------------------------------- session files (SNSS)
def snss_commands(path):
    b = open(path, "rb").read()
    if b[:4] != b"SNSS":
        return []
    off, out = 8, []
    while off + 3 <= len(b):
        size = struct.unpack_from("<H", b, off)[0]
        if size == 0:
            break
        out.append((b[off + 2], b[off + 3:off + 2 + size]))
        off += 2 + size
    return out


def _rd_str(p, o):
    n = struct.unpack_from("<i", p, o)[0]
    o += 4
    return p[o:o + n], o + ((n + 3) & ~3)


def _rd_str16(p, o):
    n = struct.unpack_from("<i", p, o)[0]
    o += 4
    return p[o:o + 2 * n].decode("utf-16le", "replace"), o + ((2 * n + 3) & ~3)


def nav_entry(payload):
    p = payload[4:]
    tab, idx = struct.unpack_from("<ii", p, 0)
    url, o = _rd_str(p, 8)
    _title, o = _rd_str16(p, o)
    state, o = _rd_str(p, o)
    return tab, idx, url.decode("latin1"), state


MARK_TXT = "Blink serialized form state version"
LONG_TEXT = 200   # implementation parameter: F8a only looks at form values of 200+ characters (free text, not form keys)


def mojo_strings(state):
    """UTF-16 strings in the page state (mojo arrays: uint32 byte count = 8 + 2 * uint32 element count)."""
    out, o, n = [], 0, len(state)
    while o + 8 <= n:
        nb, ne = struct.unpack_from("<II", state, o)
        if ne > 0 and nb == 8 + 2 * ne and o + nb <= n:
            s = state[o + 8:o + nb].decode("utf-16le", "replace")
            if sum(c.isprintable() or c in "\n\r\t" for c in s) >= 0.9 * len(s):
                out.append(s)
                o += (nb + 3) & ~3
                continue
        o += 4
    return out


def form_value_len(state):
    """Length of the longest value in the page's saved form state (0 if none)."""
    ss, best = mojo_strings(state), 0
    for i, s in enumerate(ss):
        if MARK_TXT in s:
            sect = []
            for t in ss[i + 1:]:
                if MARK_TXT in t or (t.startswith(("http://", "https://")) and sect):
                    break
                sect.append(t)
            vals = [t for t in sect[1:] if not t.startswith(("http://", "https://"))]
            if vals:
                best = max(best, max(len(v) for v in vals))
    return best


def form_text(state):
    """Longest saved form value (used for F9)."""
    ss, best = mojo_strings(state), ""
    for i, s in enumerate(ss):
        if MARK_TXT in s:
            for t in ss[i + 2:]:
                if MARK_TXT in t or t.startswith(("http://", "https://")):
                    break
                if len(t) > len(best):
                    best = t
    return best


def session_files(profile):
    d = os.path.join(profile, "Default", "Sessions")
    if not os.path.isdir(d):
        return []
    return [os.path.join(d, f) for f in sorted(os.listdir(d))
            if f.startswith("Session_") and not f.endswith("-slack")]


# ---------------------------------------------------------------- cache keys
def cache_keys(cache_data):
    keys = []
    if not cache_data or not os.path.isdir(cache_data):
        return keys
    sql = [f for f in os.listdir(cache_data) if re.fullmatch(r"sqldb\d+", f)]
    if sql:  # SQLite HTTP cache backend
        for f in sql:
            c = copy_db(os.path.join(cache_data, f))
            keys += [(k, t) for k, t in c.execute("select cache_key, last_used from resources")]
    else:    # Simple Cache backend
        for f in os.listdir(cache_data):
            if f.endswith("_0"):
                b = open(os.path.join(cache_data, f), "rb").read()
                kl = int.from_bytes(b[12:16], "little")
                keys.append((b[24:24 + kl].decode("latin1"), None))
    return keys


def bare_url(key):
    m = re.search(r"(https?://\S+)$", key)
    return m.group(1) if m else key


# ---------------------------------------------------------------- features
def extract(profile, cache_dir=None, reference=None):
    F, notes = {}, []
    hist = copy_db(os.path.join(profile, "Default", "History"))
    visits = hist.execute("select v.visit_time, v.transition, u.url from visits v join urls u on u.id = v.url "
                          "order by v.visit_time").fetchall()

    F["F1_typed_from_address_bar"] = sum(1 for _, tr, _ in visits if tr & 0xFF == TYPED and tr & ADDR_BAR)
    F["F3_typed_from_api"] = sum(1 for _, tr, _ in visits if tr & 0xFF == TYPED and tr & FROM_API)

    nap = sc = 0
    p = os.path.join(profile, "Default", "Network Action Predictor")
    if os.path.exists(p):
        nap = copy_db(p).execute("select count(*) from network_action_predictor").fetchone()[0]
    p = os.path.join(profile, "Default", "Shortcuts")
    if os.path.exists(p):
        sc = copy_db(p).execute("select count(*) from omni_box_shortcuts").fetchone()[0]
    F["F2_predictor_rows"], F["F2_shortcut_rows"] = nap, sc

    t = [v[0] for v in visits]
    gaps = [(b - a) / 1e6 for a, b in zip(t, t[1:]) if (b - a) / 1e6 > 0.5]
    F["F4_median_gap_s"] = round(statistics.median(gaps), 1) if gaps else None
    F["F5_min_gap_s"] = round(min(gaps), 1) if gaps else None
    fg = [r[0] / 1e6 for r in hist.execute("select total_foreground_duration from context_annotations")
          if r[0] and r[0] > 0]
    F["F6_median_foreground_s"] = round(statistics.median(fg), 1) if fg else None

    keys = cache_keys(cache_dir or os.path.join(profile, "Default", "Cache", "Cache_Data"))
    def top_site(k):
        m = re.search(r"https?://([^/ ]+)", k)   # first URL in a double-keyed cache key = top-frame site
        return m.group(1).lower() if m else ""
    google = sum(1 for k, _ in keys if re.search(r"(^|\.)(google\.com|gstatic\.com)$", top_site(k)))
    newtab = sum(1 for _, _, u in visits if u.startswith("chrome://newtab"))
    F["F7_newtab_visits"], F["F7_google_cache_entries"] = newtab, google
    if not keys:
        notes.append("no HTTP cache found: F7, F8b and F11 previews not available")

    # F8a session snapshots of text boxes; F10 how tabs started; F11 tab closes; F12 window activations
    groups = collections.OrderedDict()
    first_entry, tab_closed, window_active = {}, 0, 0
    for f in session_files(profile):
        for cid, pl in snss_commands(f):
            if cid == 6:
                try:
                    tab, idx, url, state = nav_entry(pl)
                except Exception:
                    continue
                if idx == 0:
                    first_entry.setdefault((os.path.basename(f), tab), url)
                groups.setdefault((os.path.basename(f), tab, idx, url), []).append(form_value_len(state))
            elif cid == 16:
                tab_closed += 1
            elif cid == 20:
                window_active += 1
    textbox = []
    for (f, tab, idx, url), lens in groups.items():
        if max(lens) < LONG_TEXT:
            continue
        distinct = len({x for x in lens if x > 0})
        pattern = "stepwise" if distinct >= 3 else ("at_once" if distinct == 1 else "unclear")
        textbox.append({"url": url[:80], "snapshots": len(lens), "max_len": max(lens), "pattern": pattern})
    F["F8a_textbox_pages"] = textbox
    starts = collections.Counter("newtab" if u.startswith("chrome://newtab") else
                                 ("about:blank" if u.startswith("about:blank") else "other")
                                 for u in first_entry.values())
    F["F10_tab_starts"] = dict(starts)

    # F8b suggestion requests (one per prefix, or one with the full term)
    terms = []
    for k, _ in keys:
        u = urllib.parse.urlparse(bare_url(k))
        qs = urllib.parse.parse_qs(u.query)
        if "wikipedia.org" in u.netloc and ("search/title" in u.path or ("api.php" in u.path and ("search" in qs or "gpssearch" in qs))):
            terms.append((qs.get("q") or qs.get("search") or qs.get("gpssearch"))[0])
    finals = [x for x in set(terms) if not any(y != x and y.lower().startswith(x.lower()) for y in terms)]
    F["F8b_suggestion_requests"] = {fin: sum(1 for x in terms if fin.lower().startswith(x.lower())) for fin in finals}

    # F8c LevelDB writes of the editor draft
    ld = os.path.join(profile, "Default", "Local Storage", "leveldb")
    if os.path.isdir(ld):
        n = 0
        for f in os.listdir(ld):
            if f.endswith((".log", ".ldb")):
                n += len(re.findall(rb"forensic_draft", open(os.path.join(ld, f), "rb").read()))
        F["F8c_draft_writes_leveldb"] = n
    else:
        F["F8c_draft_writes_leveldb"] = None
        notes.append("Local Storage is not LevelDB: F8c not available")

    # F9 exact copy of the reference text (supporting)
    if reference:
        ref = open(reference).read().rstrip("\n")
        texts = []
        for f in session_files(profile):
            for cid, pl in snss_commands(f):
                if cid == 6:
                    try:
                        _, _, url, state = nav_entry(pl)
                    except Exception:
                        continue
                    if "editor.html" in url:
                        texts.append(form_text(state))
        best = max(texts, key=len) if texts else ""
        F["F9_similarity_to_reference"] = round(difflib.SequenceMatcher(None, ref, best[:len(ref) + 5]).ratio(), 4) if best else None

    # F11 interaction traces (supporting)
    F["F11_wikipedia_previews"] = sum(1 for k, _ in keys if "/api/rest_v1/page/summary/" in k)
    ck = copy_db(os.path.join(profile, "Default", "Cookies"))
    names = {r[0] for r in ck.execute("select name from cookies")}
    F["F11_banner_dismiss_cookies"] = sorted(n for n in names if n in BANNER_COOKIES)
    F["F11_tabs_closed_one_by_one"] = tab_closed

    # F12 focus segments (supporting)
    seg = []
    p = os.path.join(profile, "segmentation_platform", "ukm_db")
    if os.path.exists(p):
        seg = [round(v / 1000, 1) for (v,) in copy_db(p).execute(
            "select metric_value from uma_metrics where upper(metric_hash) = ? order by event_timestamp",
            (SESSION_TOTAL_DURATION,))]
    F["F12_focus_segments_s"] = seg
    F["F12_window_activations"] = window_active
    return F, notes


# ---------------------------------------------------------------- frozen decision procedure
def classify(F):
    person, auto = [], []
    if F["F1_typed_from_address_bar"] > 0: person.append("F1")
    if F["F2_predictor_rows"] + F["F2_shortcut_rows"] > 0: person.append("F2")
    if F["F3_typed_from_api"] > 0: auto.append("F3")
    pats = [t["pattern"] for t in F["F8a_textbox_pages"]]
    sugg = F["F8b_suggestion_requests"]
    if "stepwise" in pats or any(n >= 3 for n in sugg.values()): person.append("F8")
    if ("at_once" in pats and "stepwise" not in pats) or (sugg and all(n == 1 for n in sugg.values())) \
            or F.get("F8c_draft_writes_leveldb") == 1:
        auto.append("F8")
    if F["F10_tab_starts"].get("newtab"): person.append("F10")
    if F["F10_tab_starts"].get("about:blank"): auto.append("F10")
    step1 = ("mixed" if person and auto else "person" if person else "automation" if auto else "undecided")

    g, fgd = F["F4_median_gap_s"], F["F6_median_foreground_s"]
    if g is not None and fgd is not None and g <= 9 and fgd <= 10:
        step2 = "unattended (this setup)"
    elif g is not None and fgd is not None and g >= 13 and fgd >= 14:
        step2 = "person in the loop (this setup)"
    else:
        step2 = "undecided"

    if step1 == "person" and step2.startswith("person"):
        cls = "Human (H)"
    elif step1 == "automation" and step2.startswith("unattended"):
        cls = "Autonomous (A) or Scripted (S), not separable"
    elif step1 == "automation" and step2.startswith("person"):
        cls = "Human-directed agent (HA), provisional"
    else:
        cls = "undecided"
    support = []
    if F["F5_min_gap_s"] is not None and F["F5_min_gap_s"] < 2: support.append("F5 < 2 s supports a person")
    if F["F11_wikipedia_previews"] or F["F11_banner_dismiss_cookies"] or F["F11_tabs_closed_one_by_one"]:
        support.append("F11: a real pointer or interface interaction occurred")
    if len(F["F12_focus_segments_s"]) > 1 or F["F12_window_activations"] > 2:
        support.append("F12: browser lost and regained focus during the session")
    return {"step1_input_method": step1, "person_evidence": person, "automation_evidence": auto,
            "step2_timing": step2, "class": cls, "supporting": support}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--cache")
    ap.add_argument("--reference")
    ap.add_argument("--json")
    a = ap.parse_args()
    feats, notes = extract(a.profile, a.cache, a.reference)
    result = {"profile": a.profile, "features": feats, "notes": notes, "decision": classify(feats),
              "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest()}
    print(json.dumps(result, indent=2, default=str))
    if a.json:
        open(a.json, "w").write(json.dumps(result, indent=2, default=str))
