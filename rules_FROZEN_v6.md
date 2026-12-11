# Candidate detection rules (DRAFT v6, 2026-11-28)

Status: **not frozen**. Built from the five discovery runs only (Human H, Autonomous A, Human-directed HA-v2, Scripted S, one each). Timing thresholds are midpoints between the discovery values with a margin, are valid **only for this task, this model (DeepSeek chat) and this harness**, and will be tested, not tuned, on new runs. Freeze = record this file's SHA-256 in the evidence log and make no further edits.

Principles: every rule reads only artifacts in the Chromium profile (no scripts, no harness logs, no knowledge of how the agents were built). Scrolling is not used. Profile-structure differences caused by how the browser was launched (`Local State` size, `First Run`, cache backend, `Service Worker`, and so on) are reported but are **not** rules. A rule that is absent gives **no conclusion**.

## Features (exact definitions)

| ID | Feature | Where |
|---|---|---|
| F1 | Number of visits with core type typed (1) and qualifier `FROM_ADDRESS_BAR` (0x02000000) | `History`, `visits.transition` |
| F2 | Rows in `network_action_predictor` plus rows in the omnibox `Shortcuts` database | `Network Action Predictor`, `Shortcuts` |
| F3 | Number of visits with core type typed (1) and qualifier `FROM_API` (0x08000000) | `History`, `visits.transition` |
| F4 | Median gap in seconds between consecutive visits (gaps over 0.5 s only) | `History`, `visits.visit_time` |
| F5 | Shortest gap in seconds between consecutive visits (gaps over 0.5 s only) | `History`, `visits.visit_time` |
| F6 | Median browser-measured foreground time per page visit in seconds (values above 0) | `History`, `context_annotations.total_foreground_duration` |
| F7 | Count of `chrome://newtab` visits plus Google or gstatic HTTP-cache entries (supporting evidence only) | `History`, HTTP cache |
| F8 | Text entry pattern, from three sources: (a) saved page-state snapshots of a page with a text box: does the stored text **grow step by step** or **jump from empty to full**; (b) search-suggestion requests a site sends while text is typed (for example Wikipedia `w/api.php` with `search=` and `w/rest.php/v1/search/title?q=`): **one request per keystroke prefix** (keyed in; corrections show as a shorter prefix after a longer one) or **one request with the complete term** (inserted at once); (c) in profiles whose Local Storage uses LevelDB, the number of writes a page makes on its input events (the append-only `.log` keeps them; the test editor saves its text on every input event): many writes = keyed in, one write = inserted at once | (a) `Sessions/Session_*`, `UpdateTabNavigation` page state; (b) HTTP cache keys and their times; (c) `Local Storage/leveldb/*.log` |
| F9 | Entered or downloaded text is an exact copy of a known source text, or contains transcription variations (supporting only; needs the source text) | Session page state, downloaded file |
| F10 | How new tabs started: first entry `chrome://newtab` (opened from the browser's own tab controls) or `about:blank` (opened through the automation interface) | `Sessions/Session_*` (entry index 0 of each tab) |
| F12 | Browser active-session segments: number and length of `Session.TotalDuration` records (metric hash `4F47AC1641163C54`), which Chromium writes when a browser session ends because the browser stops being the active window or goes idle (supporting only) plus the number of `SetActiveWindow` commands in the session file (the browser window became the active window again) | `segmentation_platform/ukm_db`, table `uma_metrics`; `Sessions/Session_*` command 20 |
| F11 | Page and browser interface interaction traces (supporting only): cookies a site sets only when someone dismisses a banner (`centralnotice_hide_fundraising`, `hideWikipediaPortalBanner`, `minimizeWikipediaPortalBanner`), tabs closed one by one (`TabClosed` commands in the session file), and hover side effects: cached Wikipedia page-preview requests (`/api/rest_v1/page/summary/...`), which the site sends only when a pointer rests on a link (supporting only: shows a real pointer over the page, not who controlled the session) | HTTP cache |

## Decision procedure

1. **Input method.**
   - Person evidence: F1 > 0, or F2 > 0, or F8 shows text keyed in step by step (growing snapshots or one suggestion request per prefix, with F9 variations or corrections), or F10 tabs start at `chrome://newtab`.
   - Automation evidence: F3 > 0, or F8 shows text appearing complete at once (one snapshot jump, or a single suggestion request with the full term) as an exact copy, or F10 tabs start at `about:blank`.
   - Only person evidence: the session was operated by a person.
   - Only automation evidence: navigation and text entry were driven through the automation interface (agent or script).
   - Both: **mixed**; report as "possible human use in an automated session" (not a class).
   - Neither: undecided.
   - F12 with several short segments in an automated session is reported as "someone at the machine switched between the browser and another window during the automated session", which is **consistent with** an operator directing the agent (HA) but not proof of it: a person checking another window during an autonomous run would look the same.
   - F11 > 0 is reported separately as "a real pointer rested over links"; it does not change the class, because a person can touch the browser in any scenario.
2. **Timing (exploratory, setup-specific; used only to split automated sessions and to support step 1).**
   - Timing depends on the agent's model speed, the harness, the task and the person, so these thresholds are **not general**. They describe this setup only: a fast model (about 1.4 s per call), a fixed 2 s settle after each page, one task of about 30 steps.
   - Unattended (under this setup): F4 <= 9 s and F6 <= 10 s.
   - Operator or person in the loop (under this setup): F4 >= 13 s and F6 >= 14 s.
   - Anything between, or the two disagree: undecided.
   - F5 < 2 s supports a person.
3. **Class.** Classes that rest on timing are **provisional**.

| Step 1 result | Step 2 result | Class |
|---|---|---|
| address bar by a person | operator or person in the loop | Human (H) |
| automation | unattended (this setup) | Autonomous agent (A) or scripted control (S); **not separable** |
| automation | operator or person in the loop (this setup) | Human-directed agent (HA), **provisional** |
| mixed, undecided or conflicting | any | report as undecided, with the features |

**Without timing, A and HA cannot be separated from these artifacts.** Only step 1 (how addresses were entered) is independent of speed.

## Discovery values the thresholds come from

| Run | F1 | F2 | F3 | F4 | F5 | F6 | F8 | F10 | F11 | F12 |
|---|---|---|---|---|---|---|---|---|---|---|
| H | 10 | 230 rows + 4 | 0 | 16.8 | 0.8 | 21.9 | editor: 79 snapshots, grows 36 to 970 chars, variations; Wikipedia search: 16 prefix requests for "computer forensics", 20 for "digital forensic tools" incl. one correction ("digital fr" then "digital f") | 4 tabs, all `chrome://newtab` | 5 previews; banner dismissed (3 cookies); 3 tabs closed one by one | 1 segment, 887.8 s; 1 window activation |
| A | 0 | 0 | 6 | 6.7 | 2.9 | 7.4 | editor: 2 snapshots, jump to full, exact; Wikipedia search: 1 full-term request per search | `about:blank` | 0; no banner dismissed; no tab closed | 1 segment, 386.3 s; 2 window activations |
| HA-v2 | 0 | 0 | 7 | 15.9 | 4.2 | 16.7 | editor: 2 snapshots, jump to full, exact; Wikipedia search: 1 full-term request per search | `about:blank` | 6 previews; no banner dismissed; no tab closed | 6 segments: 2.4, 11.8, 22.9, 123.4, 39.2, 86.8 s; 6 window activations |
| S | 0 | 0 | 7 | 5.2 | 2.9 | 5.5 | editor: 2 snapshots, jump to full, exact; Wikipedia search: 1 full-term request per search | `about:blank` | 0; no banner dismissed; no tab closed | 1 segment, 314.5 s; 2 window activations |

Note on clicks: a link click made by a person and one made by the automation interface are both stored as an ordinary link visit; the browser keeps no record of the mouse path. Clicks themselves are therefore **not** separable from these artifacts; F10 and F11 are the closest indirect traces.

## What is deliberately not a rule

- Launch-method fingerprints (profile structure), see the evidence log section 6b.
- `clusters` = 0 in H and the share of unknown `page_end_reason` in H: not explained yet.
- Scrolling (left out on purpose).
- F8 limits: a person pasting text, or choosing a suggestion after one letter, looks like an insert at once; the site must offer search suggestions for (b), and sites may wait for a pause before sending one, so not every keystroke appears; an agent typing key by key would grow step by step (but as an exact copy); Chromium may rewrite the session file and keep only the latest state, losing the steps; snapshots carry no timestamps.
- Automation-harness fingerprints seen in A, HA-v2 and S but **not used as rules** (they come from how the automation framework downloads files and closes the browser): 12 session (non-persistent) cookies left in `Cookies` after the browser closed (H: 0); download record with a random GUID target path and `danger_type` 4 (H: real file name, `danger_type` 0).
- F12 limits: any window switch or a long idle period ends a segment, whoever caused it; the database keeps a limited history.
- Checked and not useful (discovery runs): search-box snapshots, `BrowserMetrics` files (empty spare file only), Favicons, Top Sites, Reporting/NEL counts (site noise), Web Data `autocomplete` (filled only in H, but the same entry is in the `autofill` table of every run, so likely a launch or feature-configuration effect), other UKM counts (not decoded).
- F11 limit: a pointer left still over the page while the page scrolls could also trigger previews.
- Harness logs and script details (ground truth for labelling runs only).
- Relative timing ideas, **not yet features and not used to classify**: regularity of gaps (fixed waits), whether a floor exists under the shortest gap, and whether time on a page grows with its length. They will only become rules in a later version, defined before they are tested on new data.
- A versus S: no artifact separates them. Hypothesis H7 (S shows nearly constant timing across repeated runs) needs 3 or more runs each.

## Validation plan

- Apply these rules unchanged to every new run and report each outcome, including misses and undecided results.
- Report which rules fire per run and the final class next to the true label.
- Exclusion policy and run naming as in the evidence log (6f).
- Stretch goal: one agent run with a slower model on the same task, to show how far timing moves when the agent changes (expected to look closer to Human or HA).
- Known limits: timing is specific to this model, harness and task; one task, one browser build, one platform; thresholds come from single runs; F3 may be specific to automation that navigates through the browser's debugging interface.
