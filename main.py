```python
#!/usr/bin/env python3
"""
Python Log Alerting and Notification Service (PLAN)
A CLI tool for monitoring log files, detecting patterns, and sending alerts.
Useful for cloud/DevOps engineers.
"""

import argparse
import json
import logging
import re
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

logger = logging.getLogger("plan")


# ---------------------------------------------------------------------------
# Helper Classes
# ---------------------------------------------------------------------------

class PatternMatcher:
    """Compiles and matches regex patterns against log lines with severity classification."""

    SEVERITY_MAP = {
        "CRITICAL": re.compile(r"\bCRITICAL\b|\bFATAL\b|\bEMERG\b", re.IGNORECASE),
        "ERROR": re.compile(r"\bERROR\b|\bFAIL\b", re.IGNORECASE),
        "WARNING": re.compile(r"\bWARN\b|\bWARNING\b", re.IGNORECASE),
        "INFO": re.compile(r"\bINFO\b", re.IGNORECASE),
        "DEBUG": re.compile(r"\bDEBUG\b", re.IGNORECASE),
    }

    def __init__(self, patterns: list[dict]):
        self.compiled: list[dict] = []
        for p in patterns:
            try:
                regex = re.compile(p["pattern"], p.get("flags", 0) or 0)
                self.compiled.append({
                    "regex": regex,
                    "name": p.get("name", "unnamed"),
                    "severity": p.get("severity", "INFO"),
                    "cooldown": p.get("cooldown", 0),
                    "last_alert": 0.0,
                })
                logger.debug("Compiled pattern '%s': %s", p["name"], regex.pattern)
            except re.error as exc:
                logger.error("Invalid regex for pattern '%s': %s", p["name"], exc)

    def match(self, line: str) -> list[dict]:
        """Return list of matching pattern results for a single log line."""
        results = []
        now = time.time()
        for entry in self.compiled:
            if entry["regex"].search(line):
                if (now - entry["last_alert"]) >= entry["cooldown"]:
                    entry["last_alert"] = now
                    results.append({
                        "name": entry["name"],
                        "severity": entry["severity"],
                        "match": entry["regex"].search(line).group(0),
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                    })
        return results


class NotificationDispatcher:
    """Routes alert payloads to configured notification channels."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        webhook_headers: Optional[dict] = None,
        alert_file: Optional[str] = None,
        stdout: bool = True,
    ):
        self.webhook_url = webhook_url
        self.webhook_headers = webhook_headers or {}
        self.alert_file = Path(alert_file) if alert_file else None
        self.stdout = stdout
        if self.alert_file:
            self.alert_file.parent.mkdir(parents=True, exist_ok=True)

    def dispatch(self, alert: dict) -> bool:
        """Send an alert to all configured channels. Returns True if any succeeded."""
        alerts = alert.get("matches", [])
        if not alerts:
            return False

        payload = {
            "alert": alert,
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "matches": alerts,
        }
        success = False

        if self.stdout:
            self._print_alert(payload)
            success = True

        if self.alert_file:
            try:
                with self.alert_file.open("a") as fh:
                    fh.write(json.dumps(payload, indent=2) + "\n")
                success = True
            except OSError as exc:
                logger.error("Failed to write alert file: %s", exc)

        if self.webhook_url:
            try:
                self._send_webhook(payload)
                success = True
            except Exception as exc:
                logger.error("Webhook delivery failed: %s", exc)

        return success

    def _print_alert(self, payload: dict) -> None:
        severity = payload["alert"].get("severity", "UNKNOWN")
        print(f"\n[PLAN ALERT] [{severity}] {payload['generated_at']}", flush=True)
        for m in payload["matches"]:
            print(f"  Pattern: {m['name']} | Severity: {m['severity']} | Match: {m['match']}", flush=True)

    def _send_webhook(self, payload: dict) -> None:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=data,
            headers={**{"Content-Type": "application/json"}, **self.webhook_headers},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            logger.info("Webhook responded with status %d", resp.status)


# ---------------------------------------------------------------------------
# Core Functions
# ---------------------------------------------------------------------------

def load_patterns(pattern_file: Optional[str]) -> list[dict]:
    """Load pattern definitions from a JSON file. Returns empty list if none."""
    if not pattern_file:
        return []
    path = Path(pattern_file)
    if not path.exists():
        raise FileNotFoundError(f"Pattern file not found: {path}")
    try:
        with path.open() as fh:
            data = json.load(fh)
        patterns = data if isinstance(data, list) else data.get("patterns", [])
        logger.info("Loaded %d pattern(s) from %s", len(patterns), path)
        return patterns
    except (json.JSONDecodeError, KeyError) as exc:
        raise ValueError(f"Invalid pattern file {path}: {exc}") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="plan",
        description="Python Log Alerting and Notification Service — monitor logs and trigger alerts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -f /var/log/app.log -p patterns.json
  %(prog)s -f /var/log/app.log --pattern 'ERROR.*timeout' --severity ERROR
  %(prog)s -f /var/log/app.log -w https://hooks.slack.com/... --interval 5
  %(prog)s -f /var/log/app.log --follow --tail 100
        """,
    )

    # Input
    input_group = parser.add_argument_group("Input")
    input_group.add_argument("-f", "--file", required=True, help="Path to log file to monitor.")
    input_group.add_argument(
        "--tail",
        type=int,
        default=0,
        help="Only read the last N lines before starting monitoring (default: 0 = whole file).",
    )
    input_group.add_argument(
        "--follow", "-F",
        action="store_true",
        help="Continuously follow the log file for new lines (like tail -f).",
    )
    input_group.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds when using --follow (default: 1.0).",
    )

    # Patterns
    pattern_group = parser.add_argument_group("Patterns")
    pattern_group.add_argument(
        "-p", "--patterns",
        help="Path to JSON file containing pattern definitions.",
    )
    pattern_group.add_argument(
        "--pattern",
        action="append",
        metavar="REGEX",
        help="Inline regex pattern to match (can be repeated).",
    )
    pattern_group.add_argument(
        "--severity",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Default severity for inline patterns (default: INFO).",
    )
    pattern_group.add_argument(
        "--name",
        action="append",
        metavar="NAME",
        help="Name for the corresponding inline pattern (can be repeated).",
    )

    # Notifications
    notify_group = parser.add_argument_group("Notifications")
    notify_group.add_argument(
        "-w", "--webhook",
        help="Webhook URL to POST alert payloads to.",
    )
    notify_group.add_argument(
        "--webhook-header",
        action="append",
        metavar="KEY:VALUE",
        help="Extra HTTP header for webhook (can be repeated, format KEY:VALUE).",
    )
    notify_group.add_argument(
        "--alert-file",
        metavar="PATH",
        help="Write all alerts to this JSONL file in addition to other channels.",
    )
    notify_group.add_argument(
        "--no-stdout",
        action="store_true",
        help="Suppress alert output to stdout.",
    )

    # Output
    output_group = parser.add_argument_group("Output")
    output_group.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="Logging verbosity (default: INFO).",
    )
    output_group.add_argument(
        "--log-file",
        metavar="PATH",
        help="Write internal logger output to this file.",
    )

    return parser


def parse_log_line(line: str) -> dict:
    """Extract timestamp, level, and message from a common log line format."""
    ts_pattern = re.compile(
        r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    )
    level_pattern = re.compile(r"\b(CRITICAL|ERROR|WARNING|WARN|INFO|DEBUG)\b", re.IGNORECASE)

    ts_match = ts_pattern.search(line)
    level_match = level_pattern.search(line)

    return {
        "timestamp": ts_match.group(1) if ts_match else datetime.utcnow().isoformat() + "Z",
        "level": level_match.group(1).upper() if level_match else "UNKNOWN",
        "message": line.strip(),
    }


def process_log_file(
    file_path: Path,
    matcher: PatternMatcher,
    dispatcher: NotificationDispatcher,
    tail: int = 0,
    follow: bool = False,
    interval: float = 1.0,
) -> dict:
    """
    Read and process a log file, dispatching alerts on matches.

    Returns a summary dict with counts.
    """
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"Not a regular file: {file_path}")

    stats = {"lines_processed": 0, "alerts_triggered": 0, "alerts_sent": 0}

    def read_lines() -> list[str]:
        with file_path.open("r", encoding="utf-8", errors="replace") as fh:
            all_lines = fh.readlines()
        if tail > 0:
            return all_lines[-tail:]
        return all_lines

    lines = read_lines()
    logger.info("Processing %d line(s) from %s", len(lines), file_path)

    for line in lines:
        line = line.rstrip("\n\r")
        if not line:
            continue
        stats["lines_processed"] += 1
        matches = matcher.match(line)
        if matches:
            stats["alerts_triggered"] += 1
            log_info = parse_log_line(line)
            alert = {
                "file": str(file_path),
                "line_number": stats["lines_processed"],
                "severity": max(
                    (m["severity"] for m in matches),
                    key=lambda s: ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"].index(s.upper()),
                ),
                "timestamp": log_info["timestamp"],
                "matches": matches,
            }
            if dispatcher.dispatch(alert):
                stats["alerts_sent"] += 1

    if follow:
        logger.info("Following %s (interval=%.1fs)", file_path, interval)
        _follow_loop(file_path, matcher, dispatcher, stats, interval)

    return stats


def _follow_loop(
    file_path: Path,
    matcher: PatternMatcher,
    dispatcher: NotificationDispatcher,
    stats: dict,
    interval: float,
) -> None:
    """Continuously tail a log file, processing only new lines."""
    pos = file_path.stat().st_size
    logger.info("Tail position: %d bytes", pos)

    while True:
        try:
            current_size = file_path.stat().st_size
        except OSError as exc:
            logger.warning("Cannot stat file: %s", exc)
            time.sleep(interval)
            continue

        if current_size < pos:
            # File was truncated/rotated — restart from beginning
            logger.info("Log file truncated/rotated, restarting from beginning.")
            pos = 0
            continue

        if current_size > pos:
            try:
                with file_path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(pos)
                    for line in fh:
                        line = line.rstrip("\n\r")
                        if not line:
                            continue
                        stats["lines_processed"] += 1
                        matches = matcher.match(line)
                        if matches:
                            stats["alerts_triggered"] += 1
                            log_info = parse_log_line(line)
                            alert = {
                                "file": str(file_path),
                                "line_number": stats["lines_processed"],
                                "severity": max(
                                    (m["severity"] for m in matches),
                                    key=lambda s: ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"].index(s.upper()),
                                ),
                                "timestamp": log_info["timestamp"],
                                "matches": matches,
                            }
                            if dispatcher.dispatch(alert):
                                stats["alerts_sent"] += 1
                    pos = fh.tell()
            except OSError as exc:
                logger.error("Error reading file during follow: %s", exc)

        time.sleep(interval)


def build_inline_patterns(
    patterns: Optional[list[str]],
    names: Optional[list[str]],
    severity: str,
) -> list[dict]:
    """Build pattern dicts from CLI --pattern / --name arguments."""
    if not patterns:
        return []
    result = []
    for i, pat in enumerate(patterns):
        name = names[i] if names and i < len(names) else f"inline-{i + 1}"
        result.append({"pattern": pat, "name": name, "severity": severity, "cooldown": 0})
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    """Entry point for the PLAN CLI. Returns exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Configure logging
    log_handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if args.log_file:
        try:
            log_path = Path(args.log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_handlers.append(logging.FileHandler(log_path))
        except OSError as exc:
            print(f"Failed to open log file {args.log_file}: {exc}", file=sys.stderr)
            return 1
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=log_handlers,
    )

    logger.info("PLAN started — args: %s", vars(args))

    # Validate log file
    log_file = Path(args.file)
    if not log_file.exists():
        logger.error("Log file does not exist: %s", log_file)
        return 1

    # Build patterns
    patterns: list[dict] = []
    try:
        patterns.extend(load_patterns(args.patterns))
    except (FileNotFoundError, ValueError) as exc:
        logger.error("%s", exc)
        return 1
    patterns.extend(build_inline_patterns(args.patterns, args.name, args.severity))

    if not patterns:
        logger.warning("No patterns configured — will process file but never alert.")

    matcher = PatternMatcher(patterns)
    webhook_headers = {}
    if args.webhook_header:
        for header in args.webhook_header:
            if ":" not in header:
                logger.warning("Skipping malformed webhook header: %s", header)
                continue
            key, _, value = header.partition(":")
            webhook_headers[key.strip()] = value.strip()

    dispatcher = NotificationDispatcher(
        webhook_url=args.webhook,
        webhook_headers=webhook_headers,
        alert_file=args.alert_file,
        stdout=not args.no_stdout,
    )

    try:
        stats = process_log_file(
            file_path=log_file,
            matcher=matcher,
            dispatcher=dispatcher,
            tail=args.tail,
            follow=args.follow,
            interval=args.interval,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        logger.error("%s", exc)
        return 1

    logger.info(
        "Processing complete — lines: %d, alerts triggered: %d, alerts sent: %d",
        stats["lines_processed"],
        stats["alerts_triggered"],
        stats["alerts_sent"],
    )
    print(
        f"\nDone. Processed {stats['lines_processed']} lines, "
        f"triggered {stats['alerts_triggered']} alert(s), "
        f"sent {stats['alerts_sent']} notification(s).",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```