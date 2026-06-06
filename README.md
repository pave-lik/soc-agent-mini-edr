# SOC Agent Mini-EDR

Lightweight local security monitoring tool inspired by EDR/SOC systems.

## Overview

This project is a simplified Endpoint Detection & Response (EDR)-like system written in Python.

It monitors:

- Running processes
- Active network connections
- Process lifecycle changes
- Network activity changes
- Basic behavioral anomalies

And generates a risk score based on detected behavior.

---

## Features

### Process Monitoring
- Detects new and terminated processes
- Filters system noise (macOS internal services)
- Uses whitelist for known safe applications

### Network Monitoring
- Tracks active external connections
- Detects new / disconnected IPs
- Classifies IPs (PRIVATE / PUBLIC / LOOPBACK)

### Baseline Comparison
- Saves system state between runs
- Computes differences (diff engine)

### Risk Engine (v1.4)
- Behavioral risk scoring (0–100)
- Severity levels: LOW / MEDIUM / HIGH
- Frequency-based anomaly detection
- Unknown process + external IP detection

---

## Example Output

