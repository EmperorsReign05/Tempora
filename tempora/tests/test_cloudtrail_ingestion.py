import json
import subprocess
import sys
from datetime import datetime

import pytest

from tempora.parsers.cloudtrail_parser import CloudTrailParser


@pytest.mark.parametrize("event_time", [123, [], {}, False, None])
def test_non_string_event_time_is_malformed(event_time):
    line = json.dumps({"eventTime": event_time})
    assert CloudTrailParser().parse_line(line, 1) is None


@pytest.mark.parametrize(
    "value",
    ["2026-01-01T10:00:00Z", "2026-01-01T15:30:00+05:30"],
)
def test_cloudtrail_timestamps_use_utc(value):
    event = CloudTrailParser().parse_line(json.dumps({"eventTime": value}), 1)
    assert event.timestamp == datetime(2026, 1, 1, 10)


def test_invalid_optional_fields_do_not_discard_event():
    event = CloudTrailParser().parse_line(
        json.dumps(
            {
                "eventTime": "2026-01-01T10:00:00Z",
                "userIdentity": {"arn": ["invalid"], "userName": "alice"},
                "sourceIPAddress": {"invalid": True},
                "eventName": 42,
            }
        ),
        1,
    )
    assert event.actor == "alice"
    assert event.source_ip is None
    assert event.event_name is None


def test_cli_cloudtrail_continues_past_malformed_rows(tmp_path):
    source = tmp_path / "events.jsonl"
    events = [
        {"eventTime": "2026-01-01T10:00:00Z"},
        {"eventTime": 123},
        {
            "eventTime": "2026-01-01T10:00:01Z",
            "userIdentity": {"arn": ["invalid"]},
            "sourceIPAddress": ["invalid"],
        },
    ]
    source.write_text(
        "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tempora.cli",
            str(source),
            "--cloudtrail",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["metadata"]["total_lines_processed"] == 3
    assert report["anomalies"]["malformed_lines_skipped"] == 1
