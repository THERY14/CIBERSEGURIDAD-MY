"""Offline triage of synthetic DNS logs. Standard library only."""
import argparse
import csv
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


WINDOW = timedelta(minutes=5)
THRESHOLD = 5
REQUIRED = {"timestamp", "client", "query", "rcode"}


def load_events(path):
    events = []
    with Path(path).open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source)
        if not REQUIRED.issubset(reader.fieldnames or []):
            raise ValueError("CSV must contain timestamp, client, query, rcode")
        for line, row in enumerate(reader, start=2):
            try:
                when = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                if when.tzinfo is None:
                    raise ValueError("timestamp must include a timezone")
                client = row["client"].strip()
                domain = row["query"].strip().lower().rstrip(".")
                rcode = row["rcode"].strip().upper()
                labels = domain.split(".")
                if not client or not domain or not rcode or any(not label or len(label) > 63 for label in labels):
                    raise ValueError("missing or invalid field")
                events.append((when.astimezone(timezone.utc), client, domain, rcode))
            except (ValueError, AttributeError) as failure:
                raise ValueError(f"line {line}: {failure}") from failure
    return sorted(events)


def triage(events):
    findings = []
    pending = defaultdict(deque)
    for when, client, domain, rcode in sorted(events):
        if rcode == "NXDOMAIN":
            recent = pending[client]
            while recent and when - recent[0][0] > WINDOW:
                recent.popleft()
            recent.append((when, domain))
            distinct = sorted({name for _, name in recent})
            if len(distinct) >= THRESHOLD:
                findings.append({
                    "rule": "nxdomain_burst",
                    "severity": "medium",
                    "timestamp": when.isoformat(),
                    "client": client,
                    "queries": distinct,
                    "next_step": "Review endpoint processes, resolver logs and expected application activity.",
                })
                recent.clear()
        longest = max(map(len, domain.split(".")))
        if longest >= 40:
            findings.append({
                "rule": "long_dns_label",
                "severity": "low",
                "timestamp": when.isoformat(),
                "client": client,
                "query": domain,
                "label_length": longest,
                "next_step": "Check the domain and application context before escalating.",
            })
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="CSV of synthetic DNS events")
    parser.add_argument("--output", type=Path, help="Optional JSON report file")
    args = parser.parse_args(argv)
    try:
        events = load_events(args.input)
        report = {"events_reviewed": len(events), "findings": triage(events)}
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            if args.output.resolve() == Path(args.input).resolve():
                raise ValueError("output cannot overwrite input")
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
    except (OSError, ValueError) as failure:
        print(f"Error: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
