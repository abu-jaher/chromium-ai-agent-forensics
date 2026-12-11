# Chromium artifacts for human and AI-agent web sessions

Code, operator instructions and frozen decision rules for the study *Forensic Attribution of Human and AI-Agent Web Activity Using Chromium Artifacts on Linux*. The study compares four session types on Ubuntu 24.04 ARM64 virtual machines running Chromium:

| Code | Session type | Script |
|---|---|---|
| H | Human, typed in a manually launched Chromium | none (operator follows `HA instructions.txt`) |
| A | Autonomous AI agent (DeepSeek drives Playwright) | `run_agent_cumulative.py` |
| HA | Human-directed AI agent (operator types instructions to DeepSeek) | `run_agent_human_directed.py` |
| S | Scripted non-AI control (fixed Playwright code, no model) | `run_agent_S.py` |

## Files

- `run_agent_cumulative.py`: scenario A.
- `run_agent_human_directed.py`: scenario HA.
- `run_agent_S.py`: scenario S.
- `HA instructions.txt`: the 27 lines the HA operator pastes, one at a time, at the `you>` prompt. Scenario H follows the same list.
- `editor.html`: the local report editor used at the end of every session. It must be served on port 8000.
- `extract_features_FROZEN.py`: feature extraction and the three-step decision procedure. Standard library only.
- `rules_FROZEN_v6.md`: the frozen decision rules.
- `SHA256SUMS`: hashes of the files in this repository.

## Requirements

- Ubuntu 24.04 ARM64 (the study environment), Python 3.12.3.
- `pip install -r requirements.txt`, then `playwright install chromium`. The study used Playwright 1.64.0 with Chromium 156.
- A DeepSeek API key for scenarios A and HA.

## Configuration

Set these as environment variables. None of them should be written into a script.

| Variable | Purpose | Default |
|---|---|---|
| `DEEPSEEK_API_KEY` | DeepSeek API key (A and HA only) | none; the script exits if unset |
| `CHROMIUM_PATH` | Chromium binary | Playwright's bundled Chromium |
| `FORENSIC_PROFILE_DIR` | Browser profile for A, HA and S | `~/forensic-profile` |
| `AGENT_LOG_DIR` | Action logs | `~/agent_logs` |

## Running a session

1. Serve the editor from the repository folder: `python3 -m http.server 8000`. Keep it running. Scenarios A, HA and S open `http://localhost:8000/editor.html`.
2. Scenario H: launch the Chromium binary manually with `--no-sandbox --disable-gpu` in the default profile, then follow `HA instructions.txt`.
3. Scenario HA: `python3 run_agent_human_directed.py --run-id HA-01`. Paste one line of `HA instructions.txt` at a time. Wait for the prompt to return before the next line. In the report line, `\n` marks a line break: press Enter there, do not paste the characters `\n`.
4. Scenario A: `python3 run_agent_cumulative.py --run-id A-01`. The option `--bundle nav` runs navigation only; the study used the default `cum`.
5. Scenario S: `python3 run_agent_S.py --run-id S-01`.
6. Shut the VM down cleanly, then acquire the disk image. Do not analyze it on the VM.

## Feature extraction

```
python3 -I extract_features_FROZEN.py --profile <exported profile dir> [--cache <dir holding Cache_Data>] [--reference <report_text.txt>] [--json out.json]
```

Run it on a copy of the exported profile. The script copies each database to a temporary folder and does not write to the evidence. Its docstring says `extract_features.py`; the file name is `extract_features_FROZEN.py`.

## Versions and hashes

- The frozen files (`rules_FROZEN_v6.md`, `extract_features_FROZEN.py`) are unchanged. Their SHA-256 values are in `SHA256SUMS` and in the paper.
- The validated runs used the agent scripts as uploaded in the first commit of this repository. Their hashes are: `run_agent_cumulative.py` 8d7e8407…a36, `run_agent_human_directed.py` b110940b…1127, `run_agent_S.py` 7f02b6f2…b21.
- Later edits removed the hard-coded API key placeholder check and the hard-coded Chromium path, and corrected script names in comments. These edits do not change the behaviour of the runs, but they change the file bytes, so use the first-commit files to reproduce the validated runs.

## Limitations

The results describe one setup: one Chromium build, one operating system, one model (DeepSeek) and one automation framework (Playwright). See the paper for details.

## Licence

To be decided by the authors.
