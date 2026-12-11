#!/usr/bin/env python3
"""
Scenario HA (Human-Directed AI agent): the same agent, browser and tools as scenario A, but there is
NO predefined task. The agent does nothing until the human operator types an instruction in this
terminal. The operator gives instructions one at a time (e.g. "go to wiu.edu", "open the Admissions
page", ...), and the agent executes each one in the browser, then waits for the next.

Usage (after editing the CONFIG block below; keep it identical to agent_A.py):
    python3 agent_HA.py                       # auto run ID
    python3 agent_HA.py --run-id HA-CUM-01    # real run with your own ID

Type 'done' when finished or 'q' to abort. Type {REPORT} inside an instruction to insert the text of
REPORT_FILE (the standard forensics log). The operator only uses this terminal and never touches the browser.
Every instruction and the operator's think time before it are logged. Logs go to LOG_DIR (or --log-dir);
for real runs use a host-shared folder so ground-truth logs do not alter the evidence image.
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
REPORT_FILE = os.environ.get("REPORT_FILE", os.path.expanduser("~/report_text.txt"))  # standard log text, same as agent_A REPORT_TEXT
# ===== EDIT THESE (or set them as environment variables instead) =====
DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY", "YOUR DEEPSEEK_API_KEY_HERE")  # get one from https://deepseek.com
CHROMIUM_PATH = os.environ.get(
    "CHROMIUM_PATH",
    "/home/zaher-bayazid/.cache/ms-playwright/chromium-1248/chrome-linux-arm64/chrome")
PROFILE_DIR = os.environ.get("FORENSIC_PROFILE_DIR", os.path.expanduser("~/forensic-profile"))
LOG_DIR = os.environ.get("AGENT_LOG_DIR", os.path.expanduser("~/agent_logs"))
# =====================================================================
DOWNLOAD_DIR = os.path.expanduser("~/Downloads")
MODEL = "deepseek-chat"                                  # record response.model in the log too
TEMPERATURE = 0                                          # held constant across all runs
MAX_STEPS_PER_INSTRUCTION = 40   # safety limit of agent steps per operator instruction
OBS_TEXT_CHARS = 1500
MIN_SETTLE_S = 2.0             # fixed pause after every page-changing action so the page is fully rendered
MAX_WAIT_S = 180               # longest single wait() the agent may request
TYPE_MODE = "fill"                                       # "fill" (instant) or "type" (per-key)
BROWSER_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]  # use same flags for H
VIEWPORT = {"width": 1280, "height": 800}


# Neutral prompt on purpose: no persona, no "act like a human", no pacing instructions, no task.
SYSTEM_PROMPT = (
    "You are a web browsing agent controlled by a human operator. The operator gives you one instruction "
    "at a time. Carry out only the current instruction using the provided tools. After each action you "
    "receive the current page state. When the instruction is done, call finish (or reply in words if you "
    "need clarification) and wait for the next instruction. Do not do anything the operator did not ask for."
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
    {"type": "function", "function": {"name": "finish", "description": "Call when the current instruction is complete.",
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


# ---------------------------------------------------------------- interactive human direction
def load_report_text():
    """Optional: text the operator can insert into an instruction by typing {REPORT}."""
    try:
        return Path(REPORT_FILE).read_text().strip()
    except Exception:
        return None


async def ask_operator(log, n, page_url):
    """Wait for the human operator to type the next instruction. Returns (text, think_time_s)."""
    print("\n" + "=" * 72)
    print(f"[INSTRUCTION #{n}]  browser is on: {page_url}")
    print("  Type what the agent should do next and press Enter.")
    print("  {REPORT} inserts the standard report text.  'done' ends the session.  'q' aborts.")
    log.write("operator_prompt_shown", n=n, url=page_url)
    t0 = time.monotonic()
    text = (await asyncio.to_thread(input, "  you> ")).strip()
    return text, round(time.monotonic() - t0, 3)


# ---------------------------------------------------------------- main run
async def run(a):
    if DEEPSEEK_API_KEY.startswith("PASTE_"):
        sys.exit("Set DEEPSEEK_API_KEY at the top of this script first.")
    run_dir = Path(a.log_dir) / a.run_id
    run_dir.mkdir(parents=True, exist_ok=False)            # refuse to overwrite a previous run
    log = RunLog(run_dir / "actions.jsonl")
    client = OpenAI(api_key=DEEPSEEK_API_KEY, base_url="https://api.deepseek.com")
    report = load_report_text()

    manifest = {
        "run_id": a.run_id, "scenario": "HA", "mode": "operator types each instruction live",
        "start_utc": datetime.now(timezone.utc).isoformat(),
        "model_requested": MODEL, "temperature": TEMPERATURE, "type_mode": TYPE_MODE,
        "playwright": PLAYWRIGHT_VERSION, "python": sys.version, "platform": platform.platform(),
        "chromium_path": CHROMIUM_PATH, "profile_dir": PROFILE_DIR, "browser_args": BROWSER_ARGS,
        "report_text_sha256": hashlib.sha256(report.encode()).hexdigest() if report else None,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "timesync": sh(["timedatectl", "timesync-status"]),
    }
    status, steps, nudges, instructions = "not_started", 0, 0, []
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

            messages = [{"role": "system", "content": SYSTEM_PROMPT}]
            log.write("run_start", run_id=a.run_id, scenario="HA")
            print("[HA] Browser is open and idle. The agent does nothing until you type an instruction.")

            n = 0
            while True:
                n += 1
                text, think_s = await ask_operator(log, n, state["page"].url)
                if text.lower() == "q":
                    status = "aborted_by_operator"
                    log.write("operator_abort", n=n, think_s=think_s)
                    break
                if text.lower() == "done":
                    status = "finished_by_operator"
                    log.write("operator_done", n=n, think_s=think_s)
                    break
                if not text:
                    n -= 1
                    continue
                text = text.replace("\\n", "\n")        # a typed backslash-n becomes a real line break (the terminal takes one line at a time)
                if "{REPORT}" in text:
                    if not report:
                        print(f"  ! {REPORT_FILE} not found or empty; instruction not sent.")
                        n -= 1
                        continue
                    text = text.replace("{REPORT}", report)
                instructions.append({"n": n, "think_s": think_s, "text": text})
                log.write("operator_instruction", n=n, think_s=think_s, instruction=text,
                          url=state["page"].url)
                messages.append({"role": "user", "content": text})

                nudged = False
                for _ in range(MAX_STEPS_PER_INSTRUCTION):
                    steps += 1
                    log.write("llm_request", step=steps, instruction_n=n, n_messages=len(messages))
                    prune_history(messages)
                    resp = await asyncio.to_thread(
                        client.chat.completions.create, model=MODEL, messages=messages,
                        tools=TOOLS, tool_choice="auto", temperature=TEMPERATURE)
                    msg = resp.choices[0].message
                    log.write("llm_response", step=steps, instruction_n=n, model=resp.model,
                              system_fingerprint=getattr(resp, "system_fingerprint", None),
                              usage=resp.usage.model_dump() if resp.usage else None,
                              content=msg.content, tool_calls=[c.function.name for c in (msg.tool_calls or [])])
                    messages.append(msg.model_dump(exclude_none=True))
                    if msg.content:
                        print(f"  agent: {msg.content.strip()[:300]}")

                    if not msg.tool_calls:
                        # Agent replied in words (a question or a statement). Hand control back to the operator.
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
                        log.write("action_start", step=steps, instruction_n=n, tool=name, args=args,
                                  url_before=state["page"].url)
                        print(f"  -> {name} {args if name != 'type_text' else {k: (v if k != 'text' else v[:40] + '...') for k, v in args.items()}}")
                        t0 = time.monotonic()
                        ok, result = True, None
                        try:
                            if name == "finish":
                                result, done = {"status": "finished"}, True
                            else:
                                result = await execute(ctx, state, name, args)
                                if isinstance(result, dict) and result.get("title"):
                                    track["seen"].append(f"{result.get('url', '')} {result['title']}")
                        except Exception as e:
                            ok, result = False, {"error": f"{type(e).__name__}: {str(e)[:300]}"}
                        log.write("action_end", step=steps, instruction_n=n, tool=name, ok=ok,
                                  duration_s=round(time.monotonic() - t0, 4), url_after=state["page"].url,
                                  result_summary=(result.get("error") if not ok else (result or {}).get("title")))
                        messages.append({"role": "tool", "tool_call_id": call.id,
                                         "content": json.dumps(result)[:45000]})
                    if done:
                        break
                else:
                    log.write("instruction_step_limit", n=n)
                    print("  ! step limit reached for this instruction; returning control to you.")
        finally:
            # Graceful close so Chromium checkpoints SQLite WAL/SHM before VM shutdown.
            await asyncio.gather(*track.get("save_tasks", []), return_exceptions=True)   # let any download finish saving first
            await ctx.close()
            log.write("browser_closed")

    manifest.update(end_utc=datetime.now(timezone.utc).isoformat(), status=status,
                    steps=steps, n_instructions=len(instructions), instructions=instructions,
                    downloads_seen=track["downloads"], urls_visited=track["urls"],
                    dwell_s_by_site={k: round(v, 1) for k, v in track["dwell"].items()},
                    first_visit_dwell_s=track["first_leave"])
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    (run_dir / "operator_instructions.txt").write_text(
        "\n".join(f"{i['n']}. [{i['think_s']}s] {i['text']}" for i in instructions) + "\n")
    print(f"[*] {a.run_id}: {status} after {steps} steps. Logs in {run_dir}")
    print("[*] Now shut down the VM gracefully (do not just kill it).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default="HA-TEST-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--log-dir", default=LOG_DIR)
    asyncio.run(run(ap.parse_args()))