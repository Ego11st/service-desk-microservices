#!/usr/bin/env python3
"""Collect only this Compose project's logs without mounting the Docker socket."""
import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from reliability import verify_project_directory, require
from smoke import ROOT

sys.path.insert(0, str(ROOT / 'app'))
from security_events import SOURCES, HEX_ID, TIMESTAMP, normalize

STATE = ROOT / 'runtime/security-collector.json'
MAX_LINES = 2000


def utc(value=None):
    return (value or datetime.now(timezone.utc)).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def docker(args, timeout=30, stdin=None):
    # Capture raw Docker output exclusively in memory; never echo a failing command's output.
    process = subprocess.run(['docker', *args], cwd=ROOT, input=stdin, text=True, encoding='utf-8',
                             errors='replace', stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    if process.returncode:
        raise RuntimeError('Scoped Docker operation failed: ' + args[0])
    return process.stdout


def project_sources():
    verify_project_directory()
    ids = docker(['compose', 'ps', '--all', '--quiet']).splitlines()
    require(bool(ids), 'No project containers')
    labels = docker(['inspect', '--format', '{{.Id}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}', *ids]).splitlines()
    expected = os.path.normcase(os.path.normpath(str(ROOT)))
    sources = {}
    for label in labels:
        identity, source, directory = label.split('|', 2)
        require(HEX_ID.fullmatch(identity) is not None and os.path.normcase(os.path.normpath(directory)) == expected,
                'Container is outside selected project')
        require(source in SOURCES, 'Unknown project log source; update source contract')
        sources[identity] = source
    require(len(sources) == len(ids), 'Incomplete Compose source discovery')
    return sources


def parse_lines(source, identity, raw):
    lines = raw.splitlines()
    require(len(lines) < MAX_LINES, 'Log batch reached cap for ' + source + '; cursor retained')
    ordinals = Counter()
    events = []
    last_timestamp = None
    for line in lines:
        timestamp, separator, body = line.partition(' ')
        if separator and TIMESTAMP.fullmatch(timestamp):
            last_timestamp = timestamp
        else:
            require(last_timestamp is not None, 'Unexpected Docker log record format for ' + source)
            timestamp, body = last_timestamp, line
        ordinal = ordinals[timestamp]
        ordinals[timestamp] += 1
        events.append(normalize(source, identity, timestamp, ordinal, body))
    return events


def agent(action, payload):
    output = docker(['compose', 'exec', '-T', 'security-agent', 'python', 'security_stack.py', action],
                    timeout=30, stdin=json.dumps(payload, ensure_ascii=True))
    return json.loads(output)


class Collector:
    def __init__(self, state_path=STATE):
        self.state_path = state_path
        self.cursors = json.loads(state_path.read_text(encoding='utf-8')) if state_path and state_path.exists() else {}

    def save(self):
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(self.cursors, indent=2), encoding='utf-8')
        os.replace(temporary, self.state_path)

    def collect(self):
        sources = project_sources()
        end = datetime.now(timezone.utc)
        until = utc(end)
        # A two-second overlap retains boundary records; deterministic IDs make retries idempotent.
        checkpoint = utc(end - timedelta(seconds=2))
        counts = Counter()
        for identity, source in sources.items():
            since = self.cursors.get(identity, utc(end - timedelta(hours=1)))
            require(TIMESTAMP.fullmatch(since) is not None, 'Invalid collector cursor')
            output = docker(['logs', '--timestamps', '--since', since, '--until', until,
                             '--tail', str(MAX_LINES), identity])
            events = parse_lines(source, identity, output)
            for offset in range(0, len(events), 100):
                batch = events[offset:offset + 100]
                require(agent('ingest', batch) == {'accepted': len(batch)}, 'Incomplete log relay acknowledgement')
            self.cursors[identity] = checkpoint
            counts[source] += len(events)
            self.save()
        # Retain only cursors of containers that still belong to this project.
        self.cursors = {identity: self.cursors[identity] for identity in sources}
        self.save()
        return dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once', action='store_true', help='Collect a single bounded batch per component')
    args = parser.parse_args()
    collector = Collector()
    while True:
        try:
            counts = collector.collect()
            print(utc() + ' relay accepted ' + json.dumps(counts, sort_keys=True), flush=True)
        except Exception as error:
            # Do not print exception data that could include an unsanitized line or response.
            print('Collection failed; cursor retained: ' + type(error).__name__, file=sys.stderr, flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(10)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
