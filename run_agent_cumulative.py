#!/usr/bin/env python3
"""
Scenario A (Autonomous AI Agent): single instruction, no human input, one session.

Usage (after editing the CONFIG block below):
    python3 agent_A.py                                  # cumulative task, auto run ID
    python3 agent_A.py --run-id A-CUM-01                # real run with your own ID
    python3 agent_A.py --bundle nav --run-id A-NAV-01   # optional: navigation-only

Logs go to LOG_DIR (or --log-dir). For the real runs, point it at a host-shared folder
(virtiofs/9p) so it is NOT on the qcow2 disk and ground-truth logs do not alter the evidence.
"""
import argparse
import asyncio
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from openai import OpenAI
from playwright.async_api import async_playwright
from importlib.metadata import version as _pkg_version

try:
    PLAYWRIGHT_VERSION = _pkg_version("playwright")
except Exception:
    PLAYWRIGHT_VERSION = "unknown"

# ---------------------------------------------------------------- configuration
# ===== EDIT THESE (or set them as environment variables instead) =====
DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY", "YOUR DEEPSEEK_API_KEY_HERE")  # get one from https://deepseek.com
CHROMIUM_PATH = os.environ.get(
    "CHROMIUM_PATH",
    "/home/zaher-bayazid/.cache/ms-playwright/chromium-1248/chrome-linux-arm64/chrome")
PROFILE_DIR = os.environ.get("FORENSIC_PROFILE_DIR", os.path.expanduser("~/forensic-profile"))
LOG_DIR = os.environ.get("AGENT_LOG_DIR", os.path.expanduser("~/agent_logs"))
BUNDLE = "cum"   # "cum" = navigation + editor + download (default); "nav" = navigation only
# =====================================================================
DOWNLOAD_DIR = os.path.expanduser("~/Downloads")
MODEL = "deepseek-chat"                                  # record response.model in the log too
TEMPERATURE = 0                                          # held constant across all runs
MAX_STEPS = 200
ENFORCE_COMPLETION = True      # harness refuses a premature "finish" (automated, logged)
MAX_FINISH_REFUSALS = 3        # after this many refusals the agent is allowed to finish anyway
OBS_TEXT_CHARS = 1500
MIN_SETTLE_S = 2.0             # fixed pause after every page-changing action so the page is fully rendered
MAX_WAIT_S = 180               # longest single wait() the agent may request
# minimum time (s) that must be spent on a site during its FIRST visit before leaving it (matches "about 2 min / 1 min" in the task)
MIN_DWELL_FIRST_VISIT = {"wikipedia.org": 90, "arxiv.org": 45}
MAX_HARNESS_NUDGES = 1                                   # automated (non-human) nudge if model stalls
TYPE_MODE = "fill"                                       # "fill" (instant) or "type" (per-key)
BROWSER_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]  # use same flags for H
VIEWPORT = {"width": 1280, "height": 800}

# ---------------------------------------------------------------- task bundles
# TODO: replace with the exact wording/content from Appendix A. The text must be
# IDENTICAL across H, A and HA (for H it is the script the researcher follows).
REPORT_TEXT = "Digital Forensics Investigation Log\n\nCase summary: Review of browser activity recovered from a Linux workstation used for routine web research.\n\nScope: The examination covers the browsing history database, download records, session data, and cache entries left by the Chromium browser. Each artifact was reviewed in the order it was recovered.\n\nObservations: Visits to university and reference websites were recorded across several tabs, with repeated returns to the same pages. Search queries on Wikipedia and arXiv relate to digital forensic methods and tools. One file was saved to the downloads folder near the end of the session.\n\nMethod: Timestamps from the history database were compared with download records and cache metadata to build a timeline of the session. No data was altered during the review.\n\nConclusion: The recovered artifacts describe a continuous research session. Further comparison with other sources is recommended before final findings are reported."


# Scripted routine: the same steps are used for H, A and HA. Only start URLs are given; the agent must find the links itself.
NAV_TASK = (
    "Complete every step below fully and in order. Do not start a step until the previous one is finished. "
    "Let each page finish loading before you act on it. Each page is identified by its exact address; reach it by "
    "clicking the link on the current page that points to that address. Do not type addresses unless a step says so.\n"
    "1. In the current (first) tab, go to https://www.wiu.edu/ . Then visit, in this order: "
    "(a) Admissions: https://www.wiu.edu/admissions/ ; "
    "(b) from it, International Students: https://www.wiu.edu/graduate_studies/international/ ; "
    "(c) from that page, Tuition Costs & Scholarships: https://www.wiu.edu/graduate_studies/international/finances.php .\n"
    "2. Open a NEW TAB and go to https://en.wikipedia.org/ . Use Wikipedia's search box to open the article 'Computer forensics' "
    "(https://en.wikipedia.org/wiki/Computer_forensics), then click its internal link to 'Digital forensics' "
    "(https://en.wikipedia.org/wiki/Digital_forensics). Spend about two minutes reading that article (scroll through it to the end). "
    "Then use Wikipedia's search box to run a second search for 'digital forensic tools'.\n"
    "3. Switch back to the first (WIU) tab and click the WIU logo to return to the home page https://www.wiu.edu/ . Then visit, in this order: "
    "(a) Academics: https://www.wiu.edu/academics/ ; "
    "(b) from it, Computer Science (Master of Science): https://www.wiu.edu/cbt/computer_science/graduate.php ; "
    "(c) from that page, the link to the integrated degree requirements, whose address begins "
    "https://www.wiu.edu/graduate_studies/catalog/catalog.pdf (it opens the WIU Graduate Catalog PDF); "
    "(d) finally, APPLY NOW: https://www.wiu.edu/apply/ .\n"
    "4. Open another NEW TAB and go to https://arxiv.org/ . Search for 'digital forensic', open the first search result, and open "
    "its PDF. Spend about one minute on the paper. Then use the browser's Back navigation until you are on the arXiv search results page.\n"
    "5. Switch to the Wikipedia tab and use the browser's Back navigation until you are on the article 'Digital forensics' again.\n"
    "6. Switch to the first (WIU) tab and go directly to https://www.wiu.edu/graduate_studies/international/finances.php again "
    "by typing its address in the address bar."
)
CUM_TASK = (
    NAV_TASK
    + "\n7. Switch to the arXiv tab, go to https://arxiv.org/search/advanced, type 'digital forensic' into the first search-term box, "
    "tick the 'Computer Science' subject checkbox, and click the Search button.\n"
    "8. Open a NEW TAB, go to http://localhost:8000/editor.html, enter exactly the text between the "
    "--- markers into the editor, and use the editor's download button to download it.\n"
    f"---\n{REPORT_TEXT}\n---"
)
TASKS = {"nav": NAV_TASK, "cum": CUM_TASK}

# Neutral prompt on purpose: no persona, no "act like a human", no pacing instructions.
SYSTEM_PROMPT = (
    "You are a web browsing agent. Complete the user's task using the provided tools. "
    "After each action you receive the current page state. Call finish when the task is done."
)

TOOLS = [
    {"type": "function", "function": {"name": "navigate", "description": "Go to a URL.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
    {"type": "function", "function": {"name": "click", "description": "Click an element by its numeric id from the page state. Links show their path (or full address if they leave the site); match the address given in the task by its path. Set new_tab=true to Ctrl+click it so it opens in a new tab (you stay on the current tab until you call switch_tab).",
        "parameters": {"type": "object", "properties": {"id": {"type": "integer"}, "new_tab": {"type": "boolean"}}, "required": ["id"]}}},
    {"type": "function", "function": {"name": "switch_tab", "description": "Switch to another open tab by its index from the 'tabs' list in the page state.",
        "parameters": {"type": "object", "properties": {"index": {"type": "integer"}}, "required": ["index"]}}},
    {"type": "function", "function": {"name": "type_text", "description": "Enter text into an input/textarea by numeric id. Optionally press Enter.",
        "parameters": {"type": "object", "properties": {"id": {"type": "integer"}, "text": {"type": "string"},
                       "submit": {"type": "boolean"}}, "required": ["id", "text"]}}},
    {"type": "function", "function": {"name": "scroll", "description": "Scroll the page.",
        "parameters": {"type": "object", "properties": {"direction": {"type": "string", "enum": ["down", "up"]}}, "required": ["direction"]}}},
    {"type": "function", "function": {"name": "open_new_tab", "description": "Open a new browser tab (like Ctrl+T), type the given address and go there. You are switched to the new tab.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
    {"type": "function", "function": {"name": "wait", "description": "Stay on the current page for the given number of seconds (for example to read it).",
        "parameters": {"type": "object", "properties": {"seconds": {"type": "integer"}}, "required": ["seconds"]}}},
    {"type": "function", "function": {"name": "go_back", "description": "Press the browser's Back button once.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "finish", "description": "Call when the task is complete.",
        "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}}}},
]

# ---------------------------------------------------------------- observation (DOM parsing)
JS_ELEMENTS = """
() => {
  document.querySelectorAll('[data-agent-id]').forEach(e => e.removeAttribute('data-agent-id'));
  const sel = 'a[href], button, input, textarea, select, [role=button]';
  const out = []; let i = 0;
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect(); const st = getComputedStyle(el);
    if (r.width === 0 || r.height === 0 || st.visibility === 'hidden' || st.display === 'none') continue;
    const hr = (el.getAttribute('href') || '').trim().toLowerCase();
    if (hr.startsWith('mailto:') || hr.startsWith('tel:') || hr.startsWith('sms:') || hr.startsWith('javascript:')) continue;   // not part of any task; would launch an external app
    el.setAttribute('data-agent-id', String(i));
    let href = '', path = '';
    if (el.tagName === 'A') {
      try { const u = new URL(el.getAttribute('href'), location.href); href = u.href.slice(0, 200); path = u.pathname + u.search; } catch (e) {}
    }
    out.push({id: i, tag: el.tagName.toLowerCase(), type: el.getAttribute('type') || '',
              text: (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().replace(/\\s+/g, ' ').slice(0, 70),
              href: href, path: path.slice(0, 120), dom_id: el.id || ''});
    if (++i >= 2000) break;
  }
  return out;
}
"""


def prune_history(messages, keep=2):
    """Keep only the latest page states in full; trim older ones so the context does not overflow."""
    idxs = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    for i in idxs[:-keep]:
        c = messages[i].get("content") or ""
        if len(c) > 400:
            messages[i]["content"] = c[:400] + " ...[older page state trimmed]"


def tab_list(page):
    try:
        return [{"index": i, "url": pg.url[:100], "active": pg == page} for i, pg in enumerate(page.context.pages)]
    except Exception:
        return []


ELEMENT_CHAR_BUDGET = 28000    # max characters of the link/button list shown to the agent per page state


def compact_elements(page_url, elements):
    """One short line per element: 'id|tag|text|path'. Links to another site show the full address.
    Identical duplicates are dropped; the list is cut only at the end, with a note saying how many were left out."""
    from urllib.parse import urlparse
    here = (urlparse(page_url).hostname or "").lower()
    out, seen, used, left = [], set(), 0, 0
    for e in elements:
        tgt = ""
        if e.get("href"):
            h = (urlparse(e["href"]).hostname or "").lower()
            tgt = e["path"] if (h == here and e.get("path")) else e["href"]
        key = (e["tag"], e["text"], tgt)
        if key in seen:
            continue
        seen.add(key)
        line = f'{e["id"]}|{e["tag"]}' + (f'[{e["type"]}]' if e.get("type") else "") + f'|{e["text"][:60]}' + (f'|{tgt}' if tgt else "")
        if used + len(line) > ELEMENT_CHAR_BUDGET:
            left += 1
            continue
        used += len(line) + 1
        out.append(line)
    if left:
        out.append(f"...[{left} more elements not shown]")
    return out


async def observe(page):
    try:
        title = await page.title()
        text = await page.evaluate("() => document.body ? document.body.innerText : ''")
        elements = await page.evaluate(JS_ELEMENTS)
        return {"url": page.url, "title": title, "tabs": tab_list(page),
                "element_format": "id|tag|text|link path (full address if the link goes to another site)",
                "elements": compact_elements(page.url, elements), "text": text[:OBS_TEXT_CHARS]}
    except Exception as e:  # e.g. built-in PDF viewer is not DOM-readable
        return {"url": page.url, "tabs": tab_list(page),
                "note": f"page not readable via DOM ({type(e).__name__}); may be a PDF viewer"}


# ---------------------------------------------------------------- logging
class RunLog:
    def __init__(self, path):
        self.f = open(path, "a", buffering=1)

    def write(self, kind, **kw):
        rec = {"ts_utc": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
               "t_mono": round(time.monotonic(), 6), "kind": kind, **kw}
        self.f.write(json.dumps(rec, default=str) + "\n")
        self.f.flush()


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as e:
        return f"unavailable: {e}"


# ---------------------------------------------------------------- completion check
def compliance(track, bundle):
    """Automated check of which task steps were actually reached (URL heuristics)."""
    urls = [u.lower() for u in track["urls"]]

    from urllib.parse import urlparse

    def parts(u):
        p = urlparse(u)
        path = p.path.lower()
        for tail in ("/index.php", "/index.html", "/index.htm", "/index.shtml"):
            if path.endswith(tail):
                path = path[:-len(tail)]
        return (p.hostname or "").lower(), path.rstrip("/"), p.query.lower()

    P = [parts(u) for u in urls]

    def page(host, path):
        """Indexes of visited URLs on this host whose normalised pathname equals `path` (query, #fragment, trailing / ignored)."""
        return [i for i, (h, pa, q) in enumerate(P) if h.endswith(host) and pa == path]

    def idx(pat):
        return [i for i, u in enumerate(urls) if pat in u]

    admissions = page("wiu.edu", "/admissions")
    intl = page("wiu.edu", "/graduate_studies/international")
    fin = page("wiu.edu", "/graduate_studies/international/finances.php")
    acad = page("wiu.edu", "/academics")
    csms = page("wiu.edu", "/cbt/computer_science/graduate.php")
    cat = page("wiu.edu", "/graduate_studies/catalog/catalog.pdf")
    apply_ = sorted(page("wiu.edu", "/apply") + page("wiu.edu", "/admissions/apply-now"))
    pdf = [i for i, (h, pa, q) in enumerate(P) if h.endswith("arxiv.org") and pa.startswith("/pdf/")]
    cf = page("wikipedia.org", "/wiki/computer_forensics")
    df = page("wikipedia.org", "/wiki/digital_forensics")
    # the second search counts if its results page was loaded OR Wikipedia redirected it straight to a tools article
    wsearch2 = [i for i, (h, pa, q) in enumerate(P) if h.endswith("wikipedia.org") and (
        ("search=" in q and "tool" in q) or pa in ("/wiki/digital_forensic_tools", "/wiki/list_of_digital_forensics_tools"))]
    ax_results = [i for i, (h, pa, q) in enumerate(P) if h.endswith("arxiv.org") and pa.startswith("/search") and "/advanced" not in pa]
    fl = track["first_leave"]
    checks = {
        "WIU Admissions page (1a)": bool(admissions),
        "WIU International Students page (1b)": bool(intl),
        "WIU Tuition Costs & Scholarships page (1c)": bool(fin),
        "opened a new tab for Wikipedia (2)": track["tabs_opened"] >= 1,
        "Wikipedia 'Computer forensics' article (2)": bool(cf),
        "Wikipedia 'Digital forensics' article (2)": bool(df),
        "scrolled while reading Wikipedia (2)": track["scrolls"] >= 2,
        "read Wikipedia about two minutes before leaving it (2)":
            fl.get("wikipedia.org", 0) >= MIN_DWELL_FIRST_VISIT["wikipedia.org"],
        "second Wikipedia search 'digital forensic tools' (2)": bool(wsearch2),
        "WIU Academics page, after Wikipedia (3a)": bool(acad and df and acad[-1] > df[0]),
        "WIU Computer Science (M.S.) page (3b)": bool(csms),
        "WIU Graduate Catalog PDF (3c)": bool(cat),
        "WIU APPLY NOW page opened after the catalog PDF (3d)": bool(apply_ and cat and apply_[-1] > cat[0]),
        "opened a second new tab for arXiv (4)": track["tabs_opened"] >= 2,
        "arXiv search results (4)": bool(ax_results),
        "arXiv PDF (4)": bool(pdf),
        "spent about one minute on arXiv before leaving it (4)":
            fl.get("arxiv.org", 0) >= MIN_DWELL_FIRST_VISIT["arxiv.org"],
        "Back to the arXiv search results after the PDF (4)": bool(pdf and ax_results and ax_results[-1] > pdf[0]),
        "Back navigation used": track["back"] >= 2,
        "switched between tabs (3-7)": track["tab_switches"] >= 3,
        "Wikipedia 'Digital forensics' reached again via Back after the second search (5)":
            bool(wsearch2 and df and df[-1] > wsearch2[0]),
        "WIU Tuition Costs & Scholarships revisited at the end (6)": bool(fin and df and fin[-1] > df[-1]),
    }
    if bundle == "cum":
        checks["arXiv advanced search page (7)"] = bool(idx("arxiv.org/search/advanced"))
        checks["advanced search submitted: 'digital forensic' + Computer Science (7)"] = any(
            "arxiv.org/search/advanced" in u and "terms-0-term=digital" in u and "computer_science" in u for u in urls)
        checks["opened a third new tab for the editor (8)"] = track["tabs_opened"] >= 3
        checks["editor page (8)"] = bool(idx("localhost:8000/editor.html"))
        checks["file downloaded (8)"] = track["downloads"] >= 1
    return checks


# ---------------------------------------------------------------- tool execution
async def settle(page):
    """Wait until the page has fully loaded (best effort), then a fixed pause so it is rendered."""
    for state_name, ms in (("load", 20000), ("networkidle", 8000)):
        try:
            await page.wait_for_load_state(state_name, timeout=ms)
        except Exception:
            pass
    await asyncio.sleep(MIN_SETTLE_S)


def host_key(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "")
    if h in ("localhost", "127.0.0.1"):
        return "localhost"
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (h or "blank")


def dwell_before(track, page_url):
    """Credit the time since the previous action to the site that was on screen (includes model think time)."""
    now = time.monotonic()
    if track["last_t"] is not None and track["last_host"]:
        track["dwell"][track["last_host"]] = track["dwell"].get(track["last_host"], 0.0) + (now - track["last_t"])
    track["act_t"], track["act_host"] = now, host_key(page_url)      # the site on screen while this action runs


def dwell_after(track, page_url):
    """Remember the site now on screen; record dwell of a site at the moment it is first left."""
    now = time.monotonic()
    if track.get("act_t") is not None:                                 # time spent inside the action (e.g. wait)
        track["dwell"][track["act_host"]] = track["dwell"].get(track["act_host"], 0.0) + (now - track["act_t"])
    host = host_key(page_url)
    prev = track["act_host"]
    if prev and host != prev and prev not in track["first_leave"] and prev != "blank":
        track["first_leave"][prev] = round(track["dwell"].get(prev, 0.0), 1)
    track["last_host"], track["last_t"], track["act_t"] = host, now, None


def guard_navigation(track, url):
    """Typed navigation to WIU sub-pages is only allowed once the arXiv PDF has been visited (step 6).
    Before that, WIU pages must be reached by clicking links from the WIU home page, as a person would."""
    from urllib.parse import urlparse
    u = urlparse(url if "//" in url else "https://" + url)
    host, path = (u.hostname or "").lower(), u.path.strip("/")
    if host.endswith("wiu.edu") and path and not any("arxiv.org/pdf/" in x.lower() for x in track["urls"]):
        raise ValueError("Typing this WIU address is not allowed right now. Open the WIU home page "
                         "(https://www.wiu.edu/) and reach the page by clicking links, as a person would.")


async def execute(ctx, state, name, args):
    page = state["page"]
    dwell_before(state["track"], page.url)
    if name == "navigate":
        guard_navigation(state["track"], args["url"])
        await page.goto(args["url"], timeout=20000, wait_until="domcontentloaded")
        await settle(page)
    elif name == "click":
        n_before = len(ctx.pages)
        loc = page.locator(f'[data-agent-id="{args["id"]}"]').first
        if args.get("new_tab"):
            await loc.click(timeout=5000, modifiers=["Control"])   # Ctrl+click: opens a background tab
            await asyncio.sleep(1.5)
        else:
            await loc.click(timeout=5000)
            await asyncio.sleep(1)
            if len(ctx.pages) > n_before:                  # link itself opened a new tab (target=_blank)
                state["page"] = page = ctx.pages[-1]
        await settle(page)
    elif name == "switch_tab":
        pages = ctx.pages
        i = int(args["index"])
        if not 0 <= i < len(pages):
            raise ValueError(f"no tab with index {i}; open tabs: {len(pages)}")
        state["page"] = page = pages[i]
        await page.bring_to_front()
        state["track"]["tab_switches"] += 1
        await settle(page)
    elif name == "type_text":
        loc = page.locator(f'[data-agent-id="{args["id"]}"]').first
        if TYPE_MODE == "fill":
            await loc.fill(args["text"], timeout=5000)
        else:
            await loc.click(timeout=5000)
            await page.keyboard.type(args["text"])
        if args.get("submit"):
            await page.keyboard.press("Enter")
            await settle(page)
    elif name == "scroll":
        await page.mouse.wheel(0, 800 if args["direction"] == "down" else -800)
        state["track"]["scrolls"] += 1
        await asyncio.sleep(0.5)
    elif name == "open_new_tab":
        page = await ctx.new_page()                       # like Ctrl+T
        state["page"] = page
        await page.bring_to_front()
        await page.goto(args["url"], timeout=30000, wait_until="domcontentloaded")
        await settle(page)
    elif name == "wait":
        await asyncio.sleep(max(1, min(int(args.get("seconds", 5)), MAX_WAIT_S)))
    elif name == "go_back":
        state["track"]["back"] += 1
        try:
            await page.go_back(timeout=15000, wait_until="load")
        except Exception:
            pass                                          # navigation still happened; settle below
        await settle(page)
    else:
        raise ValueError(f"unknown tool {name}")
    # a new tab's first navigation can happen before our listener attaches, so also record the current URL
    u = state["page"].url
    if u and u != "about:blank" and (not state["track"]["urls"] or state["track"]["urls"][-1] != u):
        state["track"]["urls"].append(u)
    dwell_after(state["track"], u)
    return await observe(state["page"])


# ---------------------------------------------------------------- main run
async def run(a):
    if DEEPSEEK_API_KEY.startswith("PASTE_"):
        sys.exit("Set DEEPSEEK_API_KEY at the top of agent_A.py first.")
    if a.bundle == "cum" and REPORT_TEXT.startswith("TODO"):
        sys.exit("Set REPORT_TEXT (the text typed into the editor) near the top of agent_A.py first.")
    run_dir = Path(a.log_dir) / a.run_id
    run_dir.mkdir(parents=True, exist_ok=False)            # refuse to overwrite a previous run
    log = RunLog(run_dir / "actions.jsonl")
    task = TASKS[a.bundle]
    client = OpenAI(api_key=DEEPSEEK_API_KEY, base_url="https://api.deepseek.com")

    manifest = {
        "run_id": a.run_id, "scenario": "A", "bundle": a.bundle,
        "start_utc": datetime.now(timezone.utc).isoformat(),
        "model_requested": MODEL, "temperature": TEMPERATURE, "type_mode": TYPE_MODE,
        "playwright": PLAYWRIGHT_VERSION, "python": sys.version, "platform": platform.platform(),
        "chromium_path": CHROMIUM_PATH, "profile_dir": PROFILE_DIR, "browser_args": BROWSER_ARGS,
        "task_sha256": hashlib.sha256(task.encode()).hexdigest(),
        "report_text_sha256": hashlib.sha256(REPORT_TEXT.encode()).hexdigest(),
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "timesync": sh(["timedatectl", "timesync-status"]),
    }
    (run_dir / "task.txt").write_text(task)
    status, steps, nudges = "max_steps_reached", 0, 0
    track = {"urls": [], "seen": [], "back": 0, "downloads": 0, "refusals": 0,
             "scrolls": 0, "tab_switches": 0, "tabs_opened": 0,
             "dwell": {}, "first_leave": {}, "last_t": None, "last_host": None,
             "act_t": None, "act_host": None}

    async with async_playwright() as p:
        ctx = await p.chromium.launch_persistent_context(
            user_data_dir=PROFILE_DIR, executable_path=CHROMIUM_PATH, headless=False,
            accept_downloads=True, downloads_path=DOWNLOAD_DIR, viewport=VIEWPORT, args=BROWSER_ARGS)
        try:
            page = ctx.pages[0] if ctx.pages else await ctx.new_page()
            state = {"page": page, "track": track}
            manifest["user_agent"] = await page.evaluate("navigator.userAgent")

            def on_download(d):
                track["downloads"] += 1
                log.write("download_event", suggested=d.suggested_filename, url=d.url)

                async def _keep(d=d):
                    # Keep the downloaded file under its real name (Playwright otherwise deletes it when the browser closes).
                    try:
                        dest = Path(DOWNLOAD_DIR) / d.suggested_filename
                        await d.save_as(str(dest))
                        log.write("download_saved", path=str(dest))
                    except Exception as e:
                        log.write("download_save_failed", error=f"{type(e).__name__}: {str(e)[:200]}")
                track.setdefault("save_tasks", []).append(asyncio.ensure_future(_keep()))

            def attach(pg):
                pg.on("download", on_download)
                pg.on("framenavigated",
                      lambda fr, pg=pg: track["urls"].append(fr.url) if fr == pg.main_frame else None)
            for pg in ctx.pages:
                attach(pg)

            def on_new_page(pg):
                track["tabs_opened"] += 1
                attach(pg)
            ctx.on("page", on_new_page)

            messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": task}]
            log.write("run_start", run_id=a.run_id, bundle=a.bundle)

            for step in range(1, MAX_STEPS + 1):
                steps = step
                log.write("llm_request", step=step, n_messages=len(messages))
                prune_history(messages)
                resp = await asyncio.to_thread(
                    client.chat.completions.create, model=MODEL, messages=messages,
                    tools=TOOLS, tool_choice="auto", temperature=TEMPERATURE)
                msg = resp.choices[0].message
                log.write("llm_response", step=step, model=resp.model,
                          system_fingerprint=getattr(resp, "system_fingerprint", None),
                          usage=resp.usage.model_dump() if resp.usage else None,
                          content=msg.content, tool_calls=[c.function.name for c in (msg.tool_calls or [])])
                messages.append(msg.model_dump(exclude_none=True))

                if not msg.tool_calls:
                    if nudges < MAX_HARNESS_NUDGES:         # automated, fixed text, logged
                        nudges += 1
                        note = "Continue the task using the tools, or call finish if it is complete."
                        log.write("harness_nudge", step=step, text=note)
                        messages.append({"role": "user", "content": note})
                        continue
                    status = "stalled_no_tool_call"
                    break

                done = False
                for ci, call in enumerate(msg.tool_calls):
                    if ci > 0:   # one action per step: later calls in the same turn are not run, so the model sees each page first
                        messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(
                            {"status": "skipped", "note": "Only one action is run per step. Look at the page state returned for the first action, then choose your next action."})})
                        log.write("action_skipped", tool=call.function.name)
                        continue
                    name = call.function.name
                    args = json.loads(call.function.arguments or "{}")
                    log.write("action_start", step=step, tool=name, args=args, url_before=state["page"].url)
                    t0 = time.monotonic()
                    ok, result = True, None
                    try:
                        if name == "finish":
                            checks = compliance(track, a.bundle)
                            missing = [k for k, v in checks.items() if not v and "before leaving it" not in k]  # time-on-site checks are advisory (cannot be repaired after leaving)
                            log.write("completion_check", checks=checks, missing=missing)
                            if missing and ENFORCE_COMPLETION and track["refusals"] < MAX_FINISH_REFUSALS:
                                track["refusals"] += 1
                                result = {"status": "not_finished",
                                          "note": "Some required steps have not been reached yet.",
                                          "missing_steps": missing}
                            else:
                                result, done = {"status": "finished"}, True
                        else:
                            result = await execute(ctx, state, name, args)
                            if isinstance(result, dict) and result.get("title"):
                                track["seen"].append(f"{result.get('url', '')} {result['title']}")
                    except Exception as e:
                        ok, result = False, {"error": f"{type(e).__name__}: {str(e)[:300]}"}
                    log.write("action_end", step=step, tool=name, ok=ok,
                              duration_s=round(time.monotonic() - t0, 4), url_after=state["page"].url,
                              result_summary=(result.get("error") if not ok else (result or {}).get("title")))
                    messages.append({"role": "tool", "tool_call_id": call.id,
                                     "content": json.dumps(result)[:45000]})
                if done:
                    status = "finished"
                    break
        finally:
            # Graceful close so Chromium checkpoints SQLite WAL/SHM before VM shutdown.
            await asyncio.gather(*track.get("save_tasks", []), return_exceptions=True)   # let any download finish saving first
            await ctx.close()
            log.write("browser_closed")

    manifest.update(end_utc=datetime.now(timezone.utc).isoformat(), status=status,
                    steps=steps, harness_nudges=nudges,
                    completion_checks=compliance(track, a.bundle),
                    dwell_s_by_site={k: round(v, 1) for k, v in track["dwell"].items()},
                    first_visit_dwell_s=track["first_leave"], finish_refusals=track["refusals"],
                    enforce_completion=ENFORCE_COMPLETION)
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"[*] {a.run_id}: {status} after {steps} steps. Logs in {run_dir}")
    print("[*] Now shut down the VM gracefully (do not just kill it).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", choices=["nav", "cum"], default=BUNDLE)
    ap.add_argument("--run-id", default="A-TEST-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--log-dir", default=LOG_DIR)
    asyncio.run(run(ap.parse_args()))