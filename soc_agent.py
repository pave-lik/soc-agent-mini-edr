import subprocess
import json
import ipaddress
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

BASELINE_FILE = "baseline.json"
REPORTS_DIR = "reports"

WHITELIST = {
    "Telegram",
    "Code",
    "Ollama",
    "python",
    "Terminal"
}


# ----------------------------
# UTILS
# ----------------------------
def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False
        )
        return result.stdout
    except Exception as e:
        print(f"[ERROR] {e}")
        return ""


def classify_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)

        if addr.is_loopback:
            return "LOOPBACK"
        if addr.is_private:
            return "PRIVATE"
        if addr.is_link_local:
            return "LINK_LOCAL"

        return "PUBLIC"

    except Exception:
        return "UNKNOWN"


# ----------------------------
# NOISE FILTER
# ----------------------------
def is_noise_process(proc_name: str) -> bool:
    noise_keywords = [
        "/System/",
        "XPC",
        "iCloud",
        "mdworker",
        "XProtect",
        "CoreServices",
        "com.apple"
    ]

    return any(k in proc_name for k in noise_keywords)


# ----------------------------
# DATA COLLECTION
# ----------------------------
def get_processes():
    output = run_command(["ps", "-axo", "pid,comm"])

    processes = []
    lines = output.splitlines()[1:]

    for line in lines:
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2:
            continue

        pid, proc = parts

        if is_noise_process(proc):
            continue

        processes.append({
            "pid": pid,
            "process": proc
        })

    return processes


def get_network_connections():
    output = run_command(["lsof", "-i", "-n", "-P"])

    connections = []

    for line in output.splitlines()[1:]:
        if "ESTABLISHED" not in line:
            continue

        parts = line.split()
        if len(parts) < 9:
            continue

        process = parts[0]
        pid = parts[1]

        name_field = parts[-2]
        if "->" not in name_field:
            continue

        remote = name_field.split("->")[-1]
        remote_ip = remote.rsplit(":", 1)[0]

        remote_ip = remote_ip.replace("[", "").replace("]", "")

        connections.append({
            "pid": pid,
            "process": process,
            "ip": remote_ip,
            "classification": classify_ip(remote_ip)
        })

    return connections


# ----------------------------
# BASELINE
# ----------------------------
def load_baseline():
    path = Path(BASELINE_FILE)

    if not path.exists():
        return {"processes": [], "ips": []}

    return json.loads(path.read_text())


def save_baseline(processes, ips):
    baseline = {
        "processes": list(processes),
        "ips": list(ips)
    }

    Path(BASELINE_FILE).write_text(
        json.dumps(baseline, indent=2)
    )


# ----------------------------
# RISK ENGINE v1.4
# ----------------------------
def calculate_risk(snapshot):
    score = 0
    reasons = []

    # New processes
    if snapshot["new_processes"]:
        score += len(snapshot["new_processes"]) * 10
        reasons.append("New processes detected")

    # Terminated processes
    if snapshot["terminated_processes"]:
        score += len(snapshot["terminated_processes"]) * 5
        reasons.append("Process churn detected")

    # New IPs
    if snapshot["new_ips"]:
        score += len(snapshot["new_ips"]) * 8
        reasons.append("New external connections")

    # Frequency analysis (NEW v1.4)
    ip_counter = defaultdict(int)

    for conn in snapshot["network_connections"]:
        if conn["classification"] == "PUBLIC":
            ip_counter[conn["ip"]] += 1

    for ip, count in ip_counter.items():
        if count >= 3:
            score += 15
            reasons.append(f"Frequent connection to {ip}")
            break

    # Unknown process + public IP combo
    for conn in snapshot["network_connections"]:
        if conn["classification"] == "PUBLIC":
            if not any(w.lower() in conn["process"].lower() for w in WHITELIST):
                score += 20
                reasons.append("Non-whitelisted process with external connection")
                break

    score = min(score, 100)

    if score < 25:
        severity = "LOW"
    elif score < 65:
        severity = "MEDIUM"
    else:
        severity = "HIGH"

    return {
        "risk_score": score,
        "severity": severity,
        "reasons": reasons
    }


# ----------------------------
# SNAPSHOT BUILDER
# ----------------------------
def build_snapshot():
    processes = get_processes()
    connections = get_network_connections()

    current_processes = {
        p["process"]
        for p in processes
        if any(w.lower() in p["process"].lower() for w in WHITELIST)
    }

    current_ips = {c["ip"] for c in connections}

    baseline = load_baseline()

    baseline_processes = set(baseline.get("processes", []))
    baseline_ips = set(baseline.get("ips", []))

    new_processes = sorted(current_processes - baseline_processes)
    terminated_processes = sorted(baseline_processes - current_processes)

    new_ips = sorted(current_ips - baseline_ips)
    disconnected_ips = sorted(baseline_ips - current_ips)

    snapshot = {
        "snapshot_time": datetime.now(timezone.utc).isoformat(),
        "process_count": len(processes),
        "connection_count": len(connections),

        "new_processes": new_processes,
        "terminated_processes": terminated_processes,

        "new_ips": new_ips,
        "disconnected_ips": disconnected_ips,

        "processes": processes,
        "network_connections": connections
    }

    snapshot["risk"] = calculate_risk(snapshot)

    save_baseline(current_processes, current_ips)

    return snapshot


# ----------------------------
# REPORTING
# ----------------------------
def save_report(snapshot):
    Path(REPORTS_DIR).mkdir(exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_file = Path(REPORTS_DIR) / f"report_{ts}.json"

    report_file.write_text(
        json.dumps(snapshot, indent=2)
    )

    return report_file


# ----------------------------
# MAIN OUTPUT
# ----------------------------
def main():
    snapshot = build_snapshot()
    report = save_report(snapshot)

    print()
    print("[+] SOC Agent Snapshot")
    print()

    print(f"Processes: {snapshot['process_count']}")
    print(f"Connections: {snapshot['connection_count']}")
    print()

    print(f"New Processes: {len(snapshot['new_processes'])}")
    for p in snapshot["new_processes"][:10]:
        print("  +", p)

    print()

    print(f"Terminated Processes: {len(snapshot['terminated_processes'])}")
    for p in snapshot["terminated_processes"][:10]:
        print("  -", p)

    print()

    print(f"New IPs: {len(snapshot['new_ips'])}")
    for ip in snapshot["new_ips"][:10]:
        print("  +", ip)

    print()

    print(f"Disconnected IPs: {len(snapshot['disconnected_ips'])}")
    for ip in snapshot["disconnected_ips"][:10]:
        print("  -", ip)

    print()

    print("Risk Analysis:")
    print(f"  Score: {snapshot['risk']['risk_score']}/100")
    print(f"  Severity: {snapshot['risk']['severity']}")

    if snapshot["risk"]["reasons"]:
        print("  Reasons:")
        for r in snapshot["risk"]["reasons"]:
            print("   -", r)

    print()
    print(f"Report saved: {report}")
    print()


if __name__ == "__main__":
    main()
