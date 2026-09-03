# SOC Agent Mini-EDR

SOC Agent Mini-EDR is a small Python security-monitoring portfolio project inspired by endpoint detection and SOC workflows. Each CLI run captures a point-in-time view of local processes and established network connections, compares selected values with the previous baseline, applies transparent heuristic risk rules, and writes a JSON report.

It is an educational monitoring prototype, not an enterprise EDR, antivirus, incident-response platform, or security boundary.

## Project overview

The project demonstrates practical use of operating-system commands, structured telemetry, baseline comparison, IP classification, deterministic scoring, and JSON reporting. It is intentionally compact: the complete implementation is contained in `soc_agent.py` and uses only the Python standard library.

## Implemented features

### Process monitoring

- Executes `ps -axo pid,comm` for a process snapshot.
- Records process IDs and executable names/paths.
- Filters several common macOS service-name patterns from the report.
- Compares baseline entries for processes matching the configurable `WHITELIST`.
- Reports newly observed and no-longer-observed whitelisted processes.

This is snapshot-based monitoring. The program does not run continuously, subscribe to kernel events, inspect process memory, or terminate processes.

### Network monitoring

- Executes `lsof -i -n -P`.
- Parses established connections and their owning process/PID.
- Extracts remote IP addresses.
- Classifies addresses as `LOOPBACK`, `PRIVATE`, `LINK_LOCAL`, `PUBLIC`, or `UNKNOWN` using `ipaddress`.
- Compares current remote endpoints with the previous baseline.

### Baseline comparison

The first run works without a baseline: an empty baseline is used, then a new runtime `baseline.json` is written automatically. Later runs compare the current whitelisted process set and remote IP set with that file.

`baseline.json` is machine-specific runtime data and is intentionally ignored by Git. A sanitized schema example is available at `examples/baseline.example.json`.

### Risk and scoring logic

The score is deterministic and capped at 100:

| Signal | Score |
| --- | ---: |
| Each new whitelisted process | +10 |
| Each terminated whitelisted process | +5 |
| Each new network endpoint | +8 |
| Three or more public connections to one IP | +15 once |
| A non-whitelisted process with a public connection | +20 once |

Severity thresholds are `LOW` below 25, `MEDIUM` from 25 through 64, and `HIGH` from 65. These heuristics indicate changes worth reviewing; they do not prove malicious activity.

### Report generation

Each run creates `reports/report_YYYYMMDD_HHMMSS.json` containing:

- UTC snapshot time;
- process and connection counts;
- baseline differences;
- collected process and connection records;
- risk score, severity, and reasons.

Runtime reports can contain sensitive endpoint telemetry and are ignored by Git. `examples/report.example.json` is deliberately synthetic.

## Architecture

```text
soc_agent.py
  ├── command collection: ps, lsof
  ├── parsers and noise filtering
  ├── IP classification
  ├── baseline load/save
  ├── snapshot diff
  ├── heuristic risk engine
  └── JSON report writer + terminal summary

Runtime only
  ├── baseline.json
  └── reports/*.json
```

There is no server, database, background daemon, external API, cloud service, or AI model in the current implementation.

## Requirements

- Python 3.10 or newer
- `ps` with support for `-axo pid,comm`
- `lsof` for network connection collection

The current version is designed and tested on macOS. Other Unix-like systems may require parser or command adjustments. `requirements.txt` is intentionally empty apart from documentation because no third-party Python packages are used.

## Usage

Clone the repository and run:

```bash
python3 soc_agent.py
```

On the first run the program creates:

```text
baseline.json
reports/report_<timestamp>.json
```

Run it again to compare the next snapshot with the saved baseline. Review the terminal summary and the generated JSON locally.

To reset comparison state, remove your local `baseline.json`. This affects only future comparisons; previously generated reports remain separate runtime files.

## Synthetic examples

- `examples/baseline.example.json` shows the baseline schema.
- `examples/report.example.json` shows the report schema and scoring output.

All names, PIDs, timestamps, paths, and addresses in these files are fabricated. The IP addresses use loopback or private test-network space and do not describe a real endpoint.

## Security and privacy

Process paths, usernames, running applications, PIDs, IP addresses, and connection metadata can reveal sensitive information about a machine. For that reason:

- do not commit `baseline.json` or generated `reports/`;
- inspect reports before sharing them outside the machine;
- keep generated telemetry out of tickets, screenshots, and public logs unless it has been sanitized;
- run the script only on systems you own or are authorized to inspect;
- remember that command output and heuristic classifications can be incomplete or incorrect.

The agent does not require credentials, tokens, API keys, elevated privileges, or network transmission by the Python code itself. Operating-system permissions still determine what `ps` and `lsof` can observe.

## Limitations

- One snapshot is collected per invocation; there is no continuous event stream.
- Process lifecycle comparison covers only names matching the static whitelist.
- Noise filtering is a small string-based macOS heuristic.
- `lsof` output parsing depends on its text layout and records only established connections.
- Baseline updates occur after every successful snapshot, with no baseline versioning or integrity protection.
- Risk scores are simple heuristics with expected false positives and false negatives.
- No alert delivery, central management, persistence database, authentication, response actions, or tamper protection is implemented.
- Command failures currently produce an error message and an empty collection instead of a structured failure status.

## Roadmap

- Add unit tests for parsers, baseline comparison, and scoring.
- Separate collectors, models, scoring, and reporting into focused modules.
- Add CLI options for output paths, baseline management, and redacted reports.
- Improve cross-platform collection and parser validation.
- Record collection errors explicitly in reports.
- Make whitelist and noise rules configurable.
- Add optional continuous sampling and alerting without overstating detection confidence.
