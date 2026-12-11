#!/usr/bin/env python3
"""
Scenario S (Scripted non-AI control): the SAME task and route as run_agent_cumulative.py, but every decision is
written in code. No LLM, no DeepSeek, no API key, no network calls other than the websites themselves.

Why it exists: A vs S shows what the AI's decisions add; S vs H shows what automation (Playwright) adds.

This file is STANDALONE. The settings and helpers below (marked "copied from run_agent_cumulative.py") are copies, so
keep them identical to run_agent_cumulative.py: Chromium path, profile, flags, viewport, REPORT_TEXT, settle(),
dwell tracking, logging and the completion check. The manifest stores REPORT_TEXT's hash so a mismatch
with A is detectable.

Usage:
    python3 run_agent_S.py --run-id S-CUM-01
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
from urllib.parse import urlparse

from playwright.async_api import async_playwright
from importlib.metadata import version as _pkg_version

try:
    PLAYWRIGHT_VERSION = _pkg_version("playwright")
except Exception:
    PLAYWRIGHT_VERSION = "unknown"

# ---------------------------------------------------------------- configuration (copied from run_agent_cumulative.py)
CHROMIUM_PATH = os.environ.get("CHROMIUM_PATH") or None  # None = Playwright bundled Chromium
PROFILE_DIR = os.environ.get("FORENSIC_PROFILE_DIR", os.path.expanduser("~/forensic-profile"))
LOG_DIR = os.environ.get("AGENT_LOG_DIR", os.path.expanduser("~/agent_logs"))
DOWNLOAD_DIR = os.path.expanduser("~/Downloads")
MIN_SETTLE_S = 2.0             # fixed pause after every page-changing action so the page is fully rendered
MIN_DWELL_FIRST_VISIT = {"wikipedia.org": 90, "arxiv.org": 45}   # used only by the completion check
TYPE_MODE = "fill"                                       # "fill" (instant) or "type" (per-key)
BROWSER_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]  # same flags for H
VIEWPORT = {"width": 1280, "height": 800}

# Text typed into the editor in step 8. Must be IDENTICAL to REPORT_TEXT in run_agent_cumulative.py (and what H types).
REPORT_TEXT = "Digital Forensics Investigation Log\n\nCase summary: Review of browser activity recovered from a Linux workstation used for routine web research.\n\nScope: The examination covers the browsing history database, download records, session data, and cache entries left by the Chromium browser. Each artifact was reviewed in the order it was recovered.\n\nObservations: Visits to university and reference websites were recorded across several tabs, with repeated returns to the same pages. Search queries on Wikipedia and arXiv relate to digital forensic methods and tools. One file was saved to the downloads folder near the end of the session.\n\nMethod: Timestamps from the history database were compared with download records and cache metadata to build a timeline of the session. No data was altered during the review.\n\nConclusion: The recovered artifacts describe a continuous research session. Further comparison with other sources is recommended before final findings are reported."


# ---------------------------------------------------------------- logging (copied from run_agent_cumulative.py)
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


# ---------------------------------------------------------------- completion check (copied from run_agent_cumulative.py)
def compliance(track, bundle):
    """Automated check of which task steps were actually reached (URL heuristics)."""
    urls = [u.lower() for u in track["urls"]]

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
        "arXiv advanced search page (7)": bool(idx("arxiv.org/search/advanced")),
        "advanced search submitted: 'digital forensic' + Computer Science (7)": any(
            "arxiv.org/search/advanced" in u and "terms-0-term=digital" in u and "computer_science" in u for u in urls),
        "opened a third new tab for the editor (8)": track["tabs_opened"] >= 3,
        "editor page (8)": bool(idx("localhost:8000/editor.html")),
        "file downloaded (8)": track["downloads"] >= 1,
    }
    return checks


# ---------------------------------------------------------------- page loading and time-on-site (copied from run_agent_cumulative.py)
async def settle(page):
    """Wait until the page has fully loaded (best effort), then a fixed pause so it is rendered."""
    for state_name, ms in (("load", 20000), ("networkidle", 8000)):
        try:
            await page.wait_for_load_state(state_name, timeout=ms)
        except Exception:
            pass
    await asyncio.sleep(MIN_SETTLE_S)


def host_key(url):
    h = (urlparse(url).hostname or "")
    if h in ("localhost", "127.0.0.1"):
        return "localhost"
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (h or "blank")


def dwell_before(track, page_url):
    now = time.monotonic()
    if track["last_t"] is not None and track["last_host"]:
        track["dwell"][track["last_host"]] = track["dwell"].get(track["last_host"], 0.0) + (now - track["last_t"])
    track["act_t"], track["act_host"] = now, host_key(page_url)


def dwell_after(track, page_url):
    now = time.monotonic()
    if track.get("act_t") is not None:
        track["dwell"][track["act_host"]] = track["dwell"].get(track["act_host"], 0.0) + (now - track["act_t"])
    host = host_key(page_url)
    prev = track["act_host"]
    if prev and host != prev and prev not in track["first_leave"] and prev != "blank":
        track["first_leave"][prev] = round(track["dwell"].get(prev, 0.0), 1)
    track["last_host"], track["last_t"], track["act_t"] = host, now, None

# ---------------------------------------------------------------- fixed constants (never tuned per run)
READ_WIKI_S = 120        # time on the Wikipedia article ("about two minutes")
READ_ARXIV_S = 60        # time on the arXiv PDF ("about one minute")
READ_CHUNK_S = 10        # one scroll every 10 s while reading
MAX_BACK = 6             # safety limit for "press Back until ..." loops
ELEMENT_WAIT_S = 20      # how long to keep looking for a link/control (pages that build their lists with JavaScript)
MAX_FIND_SCROLLS = 15    # while looking for a link that is not visible yet, scroll down like a person would (one scroll per check)

WIU, WIKI, AX = "https://www.wiu.edu/", "https://en.wikipedia.org/", "https://arxiv.org/"
FINANCES = "https://www.wiu.edu/graduate_studies/international/finances.php"
ADVANCED = "https://arxiv.org/search/advanced"
# arXiv hides its header search box behind a toggle (#ds-search-toggle); the box itself is #ds-search-input.
ARXIV_SEARCH_SEL = '#ds-search-input:visible, input[name="query"]:visible, input[type="search"]:visible'
EDITOR = "http://localhost:8000/editor.html"

# Finds the first VISIBLE link whose normalised pathname matches (same normalisation idea as compliance()).
FIND_LINK_JS = r"""
(a) => {
  const norm = p => { p = (p || '').toLowerCase(); p = p.replace(/\/index\.(php|html?|shtml)$/, '/'); return p.replace(/\/+$/, ''); };
  document.querySelectorAll('[data-s-target]').forEach(e => e.removeAttribute('data-s-target'));
  const want = norm(a.path);
  const hits = [];
  for (const el of document.querySelectorAll('a[href]')) {
    const r = el.getBoundingClientRect(); const st = getComputedStyle(el);
    if (r.width === 0 || r.height === 0 || st.visibility === 'hidden' || st.display === 'none') continue;
    let u; try { u = new URL(el.getAttribute('href'), location.href); } catch (e) { continue; }
    if (a.host && !u.hostname.toLowerCase().endsWith(a.host)) continue;
    const p = norm(u.pathname);
    if (a.mode === 'prefix' ? p.startsWith(want) : p === want) hits.push([el, u.href]);
  }
  if (!hits.length) return null;
  let pick = hits[0];
  if (a.prefer_img) { const withImg = hits.find(h => h[0].querySelector('img, svg')); if (withImg) pick = withImg; }
  pick[0].setAttribute('data-s-target', '1');
  return pick[1];
}
"""

# Fallback finder: first VISIBLE link whose text contains the wanted text (case-insensitive).
FIND_TEXT_JS = r"""
(a) => {
  document.querySelectorAll('[data-s-target]').forEach(e => e.removeAttribute('data-s-target'));
  const want = a.text.toLowerCase();
  for (const el of document.querySelectorAll('a[href]')) {
    const r = el.getBoundingClientRect(); const st = getComputedStyle(el);
    if (r.width === 0 || r.height === 0 || st.visibility === 'hidden' || st.display === 'none') continue;
    let u; try { u = new URL(el.getAttribute('href'), location.href); } catch (e) { continue; }
    if (a.host && !u.hostname.toLowerCase().endsWith(a.host)) continue;
    if ((el.innerText || '').replace(/\s+/g, ' ').trim().toLowerCase().includes(want)) { el.setAttribute('data-s-target', '1'); return u.href; }
  }
  return null;
}
"""

# Used only when a link is not found: lists links whose address contains the wanted path's last segment, with visibility.
DIAG_LINKS_JS = r"""
(want) => {
  const seg = want.split('/').filter(Boolean).pop() || want;
  const out = [];
  for (const el of document.querySelectorAll('a[href]')) {
    const h = el.getAttribute('href') || '';
    if (!h.toLowerCase().includes(seg.toLowerCase())) continue;
    const r = el.getBoundingClientRect(); const st = getComputedStyle(el);
    out.push({href: h.slice(0, 200), text: (el.innerText || '').trim().slice(0, 80),
              w: Math.round(r.width), h: Math.round(r.height), display: st.display, visibility: st.visibility});
    if (out.length >= 15) break;
  }
  return out;
}
"""


class StepFailed(Exception):
    pass


class Runner:
    """Executes primitive browser actions with the same logging/dwell bookkeeping as agent_A.execute()."""

    def __init__(self, ctx, log, track, page):
        self.ctx, self.log, self.track, self.page, self.step = ctx, log, track, page, 0
        self.deviations = []          # every place S had to leave the click-only route (must be empty for a clean run)

    async def act(self, tool, fn, **args):
        self.step += 1
        shown = {k: (v[:40] + "..." if k == "text" and isinstance(v, str) and len(v) > 40 else v) for k, v in args.items()}
        self.log.write("action_start", step=self.step, tool=tool, args=shown, url_before=self.page.url)
        t0 = time.monotonic()
        dwell_before(self.track, self.page.url)
        ok, err = True, None
        try:
            await fn()
        except Exception as e:
            ok, err = False, f"{type(e).__name__}: {str(e)[:300]}"
        u = self.page.url
        if u and u != "about:blank" and (not self.track["urls"] or self.track["urls"][-1] != u):
            self.track["urls"].append(u)        # same as A: a new tab's first navigation may precede our listener
        dwell_after(self.track, u)
        title = None
        try:
            title = await self.page.title()
        except Exception:
            pass
        self.log.write("action_end", step=self.step, tool=tool, ok=ok,
                       duration_s=round(time.monotonic() - t0, 4), url_after=u,
                       result_summary=err if not ok else title)
        if not ok:
            raise StepFailed(f"step {self.step} {tool} {shown}: {err}")

    # ---- primitives (same Playwright calls as agent_A.execute) ----
    async def navigate(self, url):
        async def f():
            await self.page.goto(url, timeout=20000, wait_until="domcontentloaded")
            await settle(self.page)
        await self.act("navigate", f, url=url)

    async def open_new_tab(self, url):
        async def f():
            self.page = await self.ctx.new_page()           # like Ctrl+T
            await self.page.bring_to_front()
            await self.page.goto(url, timeout=30000, wait_until="domcontentloaded")
            await settle(self.page)
        await self.act("open_new_tab", f, url=url)

    async def _after_click(self, n_before):
        await asyncio.sleep(1)
        if len(self.ctx.pages) > n_before:                  # the link opened a new tab (target=_blank)
            self.page = self.ctx.pages[-1]
        await settle(self.page)

    async def click_link(self, path, host=None, mode="eq", label="", text=None, prefer_img=False):
        async def f():
            query = {"path": path, "host": host, "mode": mode, "prefer_img": prefer_img}
            href = await self.page.evaluate(FIND_LINK_JS, query)
            t_end = time.monotonic() + ELEMENT_WAIT_S
            n_scrolls = 0
            while not href and time.monotonic() < t_end:        # not visible yet: scroll down / wait for JavaScript-built content
                if n_scrolls < MAX_FIND_SCROLLS:
                    n_scrolls += 1
                    await self.page.mouse.wheel(0, 800)
                    self.track["scrolls"] += 1
                    self.log.write("find_scroll", step=self.step, n=n_scrolls, wanted=path)
                    await asyncio.sleep(0.7)
                else:
                    await asyncio.sleep(0.5)
                href = await self.page.evaluate(FIND_LINK_JS, query)
            diag_found = None
            if not href:
                diag = await self.page.evaluate(DIAG_LINKS_JS, path)
                diag_found = json.dumps(diag)[:900]
                self.log.write("link_diagnostic", wanted=path, url=self.page.url, candidates=diag)
                if text:                                        # fallback 1: find the link by its visible text
                    href = await self.page.evaluate(FIND_TEXT_JS, {"text": text, "host": host})
                    if href:
                        self.deviations.append({"step": self.step, "kind": "found_by_text", "wanted": path, "href": href})
                        self.log.write("deviation", step=self.step, how="found_by_text", wanted=path, href=href)
            if not href:
                raise RuntimeError(f"no visible link to {path} after waiting {ELEMENT_WAIT_S}s; "
                                   f"links containing its last segment: {diag_found}")
            n_before = len(self.ctx.pages)
            await self.page.locator('[data-s-target="1"]').first.click(timeout=5000)
            await self._after_click(n_before)
        await self.act("click", f, link_path=path, label=label)

    async def click_sel(self, selectors, label=""):
        async def f():
            sels = [selectors] if isinstance(selectors, str) else selectors
            t_end = time.monotonic() + ELEMENT_WAIT_S
            while time.monotonic() < t_end and not any([await self.page.locator(x).count() for x in sels]):
                await asyncio.sleep(0.5)
            for s in sels:
                loc = self.page.locator(s)
                if await loc.count():
                    n_before = len(self.ctx.pages)
                    await loc.first.click(timeout=5000)
                    await self._after_click(n_before)
                    return
            raise RuntimeError(f"none of the selectors matched: {sels}")
        await self.act("click", f, selector=str(selectors), label=label)

    async def type_text(self, selector, text, submit=False):
        async def f():
            loc = self.page.locator(selector).first
            if TYPE_MODE == "fill":
                await loc.fill(text, timeout=5000)
            else:
                await loc.click(timeout=5000)
                await self.page.keyboard.type(text)
            if submit:
                try:                                        # wait for the navigation the Enter key starts (no LLM delay here to hide the race)
                    async with self.page.expect_navigation(timeout=10000):
                        await self.page.keyboard.press("Enter")
                except Exception:
                    pass
                await settle(self.page)
        await self.act("type_text", f, selector=selector, text=text, submit=submit)

    async def expand(self, header_sel, container_sel, label=""):
        """Open a collapsed section by clicking its header, unless it is already open (a second click would close it)."""
        async def f():
            cont = self.page.locator(container_sel).first
            if await cont.count() and await cont.is_visible():
                return                                          # already open
            await self.page.locator(header_sel).first.click(timeout=10000)
            await asyncio.sleep(1)
            await cont.wait_for(state="visible", timeout=10000)
            await settle(self.page)
        await self.act("click", f, selector=header_sel, label=label)

    async def tick(self, selector, label_selector=None):
        async def f():
            loc = self.page.locator(selector).first
            try:
                await loc.check(timeout=5000)
            except Exception:
                if not label_selector:
                    raise
                await self.page.locator(label_selector).first.click(timeout=5000)
        await self.act("click", f, selector=selector, label="tick checkbox")

    async def scroll_down(self):
        async def f():
            await self.page.mouse.wheel(0, 800)
            self.track["scrolls"] += 1
            await asyncio.sleep(0.5)
        await self.act("scroll", f, direction="down")

    async def wait(self, seconds):
        async def f():
            await asyncio.sleep(seconds)
        await self.act("wait", f, seconds=seconds)

    async def read(self, total_s):
        """Stay on the page for total_s seconds, scrolling down once per READ_CHUNK_S."""
        for _ in range(int(total_s // READ_CHUNK_S)):
            await self.scroll_down()
            await self.wait(READ_CHUNK_S - 0.5)

    async def switch_to(self, page):
        async def f():
            self.page = page
            await page.bring_to_front()
            self.track["tab_switches"] += 1
            await settle(page)
        await self.act("switch_tab", f, index=self.ctx.pages.index(page))

    async def go_back(self):
        async def f():
            self.track["back"] += 1
            try:
                await self.page.go_back(timeout=15000, wait_until="load")
            except Exception:
                pass                                        # navigation still happened; settle below
            await settle(self.page)
        await self.act("go_back", f)

    async def back_until(self, test, what):
        for _ in range(MAX_BACK):
            if test(urlparse(self.page.url)):
                return
            await self.go_back()
        if not test(urlparse(self.page.url)):
            raise StepFailed(f"Back did not reach {what} within {MAX_BACK} presses (now {self.page.url})")


# ---------------------------------------------------------------- the scripted routine (task steps 1-8)
async def routine(r):
    wiu = r.page
    # 1. WIU: home -> Admissions -> International Students -> Tuition Costs & Scholarships
    await r.navigate(WIU)
    await r.click_link("/admissions/", "wiu.edu", label="Admissions", text="Admissions")
    await r.click_link("/graduate_studies/international/", "wiu.edu", label="International Students", text="International Students")
    await r.click_link("/graduate_studies/international/finances.php", "wiu.edu", label="Tuition Costs & Scholarships", text="Tuition Costs")

    # 2. new tab: Wikipedia
    await r.open_new_tab(WIKI)
    wiki = r.page
    await r.type_text('input[name="search"]:visible', "Computer forensics", submit=True)
    if not r.page.url.lower().endswith("/wiki/computer_forensics"):         # search results page instead of the article
        await r.click_link("/wiki/Computer_forensics", "wikipedia.org", label="Computer forensics")
    await r.click_link("/wiki/Digital_forensics", "wikipedia.org", label="Digital forensics")
    await r.read(READ_WIKI_S)
    await r.type_text('input[name="search"]:visible', "digital forensic tools", submit=True)

    # 3. back to the WIU tab: logo -> Academics -> CS (M.S.) -> catalog PDF -> APPLY NOW
    await r.switch_to(wiu)
    await r.click_link("/", "www.wiu.edu", label="WIU logo", prefer_img=True)
    await r.click_link("/academics/", "wiu.edu", label="Academics", text="Academics")
    await r.expand("#gradheader", "#gradcontainer", label="open the Graduate Programs section")
    await r.click_link("/cbt/computer_science/graduate.php", "wiu.edu", label="Computer Science (M.S.)", text="Computer Science (Master of Science)")
    n_tabs = len(r.ctx.pages)
    await r.click_link("/graduate_studies/catalog/catalog.pdf", "wiu.edu", mode="prefix", label="integrated degree requirements (catalog PDF)")
    if len(r.ctx.pages) > n_tabs:                                           # PDF opened in a new tab: return to the WIU tab
        await r.switch_to(wiu)
    elif r.page.url.lower().split("?")[0].split("#")[0].endswith("catalog.pdf"):   # PDF opened in the same tab: go back
        await r.go_back()
    await r.click_link("/apply/", "wiu.edu", label="APPLY NOW", text="Apply Now")

    # 4. new tab: arXiv search -> first result -> its PDF -> about one minute -> Back to the results
    await r.open_new_tab(AX)
    ax = r.page
    await r.expand("#ds-search-toggle", ARXIV_SEARCH_SEL, label="open the arXiv search box")
    await r.type_text(ARXIV_SEARCH_SEL, "digital forensic", submit=True)
    await r.click_sel(["li.arxiv-result p.list-title a", "li.arxiv-result a[href*='/abs/']"], label="first result")
    await r.click_sel(["a.download-pdf", "a[href*='/pdf/']"], label="PDF")
    await r.read(READ_ARXIV_S)
    await r.back_until(lambda u: u.path.startswith("/search") and "/advanced" not in u.path, "the arXiv search results")

    # 5. Wikipedia tab: Back until the 'Digital forensics' article
    await r.switch_to(wiki)
    await r.back_until(lambda u: u.path.lower() == "/wiki/digital_forensics", "the 'Digital forensics' article")

    # 6. WIU tab: type the address of the finances page
    await r.switch_to(wiu)
    await r.navigate(FINANCES)

    # 7. arXiv tab: advanced search
    await r.switch_to(ax)
    await r.navigate(ADVANCED)
    await r.type_text('input[name="terms-0-term"]', "digital forensic")
    await r.tick('input[name="classification-computer_science"]', 'label[for="classification-computer_science"]')
    await r.click_sel(['form:has(input[name="terms-0-term"]) button.is-link:visible',
                       'form:has(input[name="terms-0-term"]) button:has-text("Search"):visible',
                       'button.is-link:has-text("Search"):visible'], label="Search")

    # 8. new tab: editor, enter the report text, download
    await r.open_new_tab(EDITOR)
    await r.type_text("textarea", REPORT_TEXT)
    await r.click_sel(['button:has-text("Download")', 'a:has-text("Download")', 'input[value*="ownload" i]',
                       '[id*="download" i]'], label="download button")
    await asyncio.sleep(2)


# ---------------------------------------------------------------- main run
async def run(a):
    run_dir = Path(a.log_dir) / a.run_id
    run_dir.mkdir(parents=True, exist_ok=False)            # refuse to overwrite a previous run
    log = RunLog(run_dir / "actions.jsonl")
    src = Path(__file__).read_bytes()

    manifest = {
        "run_id": a.run_id, "scenario": "S", "mode": "scripted, no LLM",
        "start_utc": datetime.now(timezone.utc).isoformat(),
        "playwright": PLAYWRIGHT_VERSION, "python": sys.version, "platform": platform.platform(),
        "chromium_path": CHROMIUM_PATH, "profile_dir": PROFILE_DIR, "browser_args": BROWSER_ARGS,
        "type_mode": TYPE_MODE, "min_settle_s": MIN_SETTLE_S,
        "read_wiki_s": READ_WIKI_S, "read_arxiv_s": READ_ARXIV_S, "read_chunk_s": READ_CHUNK_S,
        "script_sha256": hashlib.sha256(src).hexdigest(),
        "report_text_sha256": hashlib.sha256(REPORT_TEXT.encode()).hexdigest(),
        "timesync": sh(["timedatectl", "timesync-status"]),
    }
    status, steps, failure, deviations = "finished", 0, None, []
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

            log.write("run_start", run_id=a.run_id, scenario="S")
            r = Runner(ctx, log, track, page)
            try:
                await routine(r)
            except StepFailed as e:
                status, failure = "failed_step", str(e)
                log.write("step_failed", detail=failure)
                print(f"[!] stopped on page: {r.page.url}")
                if a.pause_on_fail:             # debugging only: look at the page before the browser closes
                    await asyncio.to_thread(input, "[!] Browser left open. Inspect the page, then press Enter to close it. ")
            steps = r.step
            deviations = r.deviations
        finally:
            # Graceful close so Chromium checkpoints SQLite WAL/SHM before VM shutdown.
            await asyncio.gather(*track.get("save_tasks", []), return_exceptions=True)   # let any download finish saving first
            await ctx.close()
            log.write("browser_closed")

    manifest.update(end_utc=datetime.now(timezone.utc).isoformat(), status=status, failure=failure,
                    steps=steps, deviations=deviations, completion_checks=compliance(track, "cum"),
                    dwell_s_by_site={k: round(v, 1) for k, v in track["dwell"].items()},
                    first_visit_dwell_s=track["first_leave"], downloads_seen=track["downloads"],
                    urls_visited=track["urls"])
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    missing = [k for k, v in manifest["completion_checks"].items() if not v]
    print(f"[*] {a.run_id}: {status} after {steps} actions. Logs in {run_dir}")
    if failure:
        print(f"[!] {failure}")
    if deviations:
        print("[!] DEVIATIONS (the run left the click-only route; note them in the run sheet):", *deviations, sep="\n    ")
    if missing:
        print("[!] steps not verified by the completion check:", *missing, sep="\n    - ")
        if any("Wikipedia" in m for m in missing):
            print("[i] Wikipedia addresses S visited, in order:", *[u for u in track["urls"] if "wikipedia.org" in u], sep="\n    ")
    print("[*] Now shut down the VM gracefully (do not just kill it).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default="S-TEST-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--log-dir", default=LOG_DIR)
    ap.add_argument("--pause-on-fail", action="store_true", help="debugging: keep the browser open when a step fails")
    asyncio.run(run(ap.parse_args()))