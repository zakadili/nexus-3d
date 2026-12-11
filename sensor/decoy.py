"""Loopback HTTP decoy with an owner-only, aggregate-only report channel."""

import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import select
import socket
import stat
import sys
import time


UTC = timezone.utc
SCHEMA = "nexus.sensor.v1"
METHODS = {"GET": "get", "HEAD": "head", "POST": "post"}
RESPONSE = (b"HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\n"
            b"Connection: close\r\nContent-Length: 0\r\n\r\n")


def stamp(instant):
    return instant.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Counters:
    def __init__(self, now):
        self.started = self.last = now
        self.hours = {}

    def advance(self, now):
        # A backwards clock step invalidates the observation interval.
        if now < self.last:
            self.started = now
            self.hours.clear()
        self.last = now
        hour = now.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
        cutoff = hour - timedelta(hours=23)
        for key in list(self.hours):
            if key < cutoff:
                del self.hours[key]
        return hour

    def record(self, method, now):
        hour = self.advance(now)
        bucket = self.hours.setdefault(hour, dict(get=0, head=0, post=0, other=0))
        category = METHODS.get(method, "other")
        bucket[category] = min(2_147_483_647, bucket[category] + 1)

    def report(self, now):
        self.advance(now)
        return {
            "schema": SCHEMA, "started_at": stamp(self.started), "generated_at": stamp(now),
            "hours": [{"hour": stamp(k), **v} for k, v in sorted(self.hours.items())],
        }


def read_method(conn):
    """Keep only the method of a complete, bounded HTTP/1 header block."""
    deadline = time.monotonic() + 1
    header = bytearray()
    while len(header) < 8192:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        conn.settimeout(remaining)
        chunk = conn.recv(min(1024, 8192 - len(header)))
        if not chunk:
            return None
        header.extend(chunk)
        if b"\r\n\r\n" in header:
            fields = header.partition(b"\r\n")[0].split(b" ")
            if (len(fields) == 3 and fields[1] and fields[2] in (b"HTTP/1.0", b"HTTP/1.1")
                    and len(fields[0]) <= 32 and fields[0].isalpha()):
                return fields[0].decode("ascii")
            return None
    return None


def check_directory(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("The report directory must be private and owned by this user.")


def run(http, reports):
    counters = Counters(datetime.now(UTC))
    while True:
        ready, _, _ = select.select([reports, http], [], [], 30)
        counters.advance(datetime.now(UTC))
        for listener in ready:
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(1)
                    if listener is reports:
                        data = counters.report(datetime.now(UTC))
                        conn.sendall(json.dumps(data).encode("ascii"))
                    else:
                        method = read_method(conn)
                        if method:
                            counters.record(method, datetime.now(UTC))
                            conn.sendall(RESPONSE)
            except OSError:
                # Disconnects and timeouts must not log request data.
                continue


def serve(path, port):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    check_directory(path.parent)
    lock = os.open(path.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with socket.create_server(("127.0.0.1", port), backlog=32) as http, \
                socket.socket(socket.AF_UNIX) as reports:
            if path.is_socket():  # Stale socket after an unclean shutdown.
                path.unlink()
            reports.bind(str(path))
            try:
                reports.listen(2)
                print(f"Decoy listening on 127.0.0.1:{port}", file=sys.stderr, flush=True)
                run(http, reports)
            finally:
                path.unlink(missing_ok=True)
    finally:
        os.close(lock)


def validated(data):
    """Rebuild only the documented fields before emitting a local report."""
    def parse(value):
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)

    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError("Invalid local report.")
    started, now = parse(data["started_at"]), parse(data["generated_at"])
    rows = data["hours"]
    if started > now or not isinstance(rows, list) or len(rows) > 24:
        raise ValueError("Invalid report interval.")
    result = Counters(started)
    latest = result.advance(now)
    earliest = max(started.replace(minute=0, second=0), latest - timedelta(hours=23))
    for row in rows:
        hour = parse(row["hour"])
        counts = {key: row[key] for key in ("get", "head", "post", "other")}
        if (hour.minute or hour.second or not earliest <= hour <= latest
                or hour in result.hours or any(type(n) is not int or not 0 <= n <= 2_147_483_647
                                             for n in counts.values()) or not sum(counts.values())):
            raise ValueError("Invalid hourly bucket.")
        result.hours[hour] = counts
    return result.report(now)


def export(path):
    check_directory(path.parent)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(4)
        client.connect(str(path))
        with client.makefile("rb") as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            raise ValueError("Local report exceeds 8 KiB.")
        print(json.dumps(validated(json.loads(raw)), separators=(",", ":")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve").add_argument("--port", type=int, default=8787)
    commands.add_parser("report")
    args = parser.parse_args()
    path = Path.home() / ".nexus-decoy" / "report.sock"
    try:
        if args.command == "serve":
            if not 1024 <= args.port <= 65535:
                parser.error("Choose a port between 1024 and 65535.")
            serve(path, args.port)
        else:
            export(path)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        parser.exit(1, f"Sensor unavailable: {exc}\n")
    except (ValueError, KeyError, TypeError, RecursionError):
        parser.exit(1, "Invalid local report.\n")


if __name__ == "__main__":
    main()
