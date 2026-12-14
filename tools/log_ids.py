#!/usr/bin/env python3
"""Offline IDS for authorized normalized JSONL firewall/authentication logs.
Does not sniff packets, scan hosts, contact IPs, or access systems.
Fields: timestamp (ISO-8601), source_ip, event_type; optional destination_port/protocol.
"""
import argparse, collections, datetime as dt, ipaddress, json, sys
WINDOW = dt.timedelta(seconds=60)
ALLOWED = {"auth_failed", "connection_attempt", "firewall_deny", "http_rate_limit"}

def parse_time(value):
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None: parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)

def load_events(path):
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip(): continue
            try:
                row = json.loads(line)
                if row.get("event_type") not in ALLOWED: raise ValueError("unsupported event_type")
                row["timestamp"] = parse_time(row["timestamp"])
                row["source_ip"] = str(ipaddress.ip_address(row["source_ip"]))
                port = row.get("destination_port")
                if port is not None and not 1 <= int(port) <= 65535: raise ValueError("destination_port out of range")
                rows.append(row)
            except Exception as exc: raise ValueError(f"Invalid log line {line_no}: {exc}") from exc
    return sorted(rows, key=lambda r: r["timestamp"])

def detect(rows):
    by_ip = collections.defaultdict(list)
    for row in rows: by_ip[row["source_ip"]].append(row)
    alerts = []
    for ip, items in by_ip.items():
        for index, current in enumerate(items):
            start = current["timestamp"] - WINDOW
            window = [e for e in items[:index+1] if start < e["timestamp"] <= current["timestamp"]]
            failures = sum(e["event_type"] == "auth_failed" for e in window)
            conn = [e for e in window if e["event_type"] in {"connection_attempt", "firewall_deny"}]
            ports = {int(e["destination_port"]) for e in conn if e.get("destination_port") is not None}
            tcp = sum(e["event_type"] == "connection_attempt" and str(e.get("protocol", "")).upper() == "TCP" for e in window)
            if failures == 8: alerts.append({"rule":"AUTH_FAILURE_BURST","severity":"high","source_ip":ip,"count":failures,"window_seconds":60})
            if len(ports) >= 12 and len(conn) >= 15 and not any(a["rule"]=="POSSIBLE_PORT_SCAN" and a["source_ip"]==ip for a in alerts):
                alerts.append({"rule":"POSSIBLE_PORT_SCAN","severity":"medium","source_ip":ip,"connections":len(conn),"distinct_ports":len(ports),"window_seconds":60})
            if tcp >= 100 and not any(a["rule"]=="TCP_CONNECTION_SURGE" and a["source_ip"]==ip for a in alerts):
                alerts.append({"rule":"TCP_CONNECTION_SURGE","severity":"medium","source_ip":ip,"count":tcp,"window_seconds":60,"note":"Heuristic only; not confirmation of a SYN flood."})
    for alert in alerts:
        alert["confidence"]="heuristic"
        alert["attribution"]="An IP address identifies an observed network endpoint, not a confirmed person."
    return alerts

def main():
    parser=argparse.ArgumentParser(description="Analyze authorized normalized security logs (JSONL).")
    parser.add_argument("logfile",help="Path to authorized JSONL log file")
    args=parser.parse_args()
    try:
        rows=load_events(args.logfile)
        print(json.dumps({"events_analyzed":len(rows),"alerts":detect(rows),"scope":"offline analysis of operator-supplied logs","limitations":"Heuristic signals require human review; no identity attribution."},indent=2))
    except (OSError,ValueError) as exc:
        print(f"Error: {exc}",file=sys.stderr); return 2
    return 0

if __name__ == "__main__": raise SystemExit(main())
