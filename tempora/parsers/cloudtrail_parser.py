import json
from datetime import datetime, timezone
from typing import Optional
from tempora.core.models import NormalizedEvent
from tempora.parsers.base import BaseParser


def _optional_text(value: object) -> Optional[str]:
    return value if isinstance(value, str) and value.strip() else None


class CloudTrailParser(BaseParser):
    def parse_line(self, line: str, line_num: int) -> Optional[NormalizedEvent]:
        line = line.strip()
        # Fast exit for non-JSON lines
        if not line or not line.startswith("{"):
            return None

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None

        event_time_str = _optional_text(data.get("eventTime"))
        if not event_time_str:
            return None

        try:
            # CloudTrail uses ISO8601 e.g. 2024-10-14T10:00:00Z
            if event_time_str.endswith("Z"):
                event_time_str = event_time_str[:-1] + "+00:00"
            timestamp = datetime.fromisoformat(event_time_str)
            if timestamp.tzinfo is not None:
                # Normalize before dropping tzinfo to keep the existing naive API.
                timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            return None

        actor = None
        user_identity = data.get("userIdentity", {})
        if isinstance(user_identity, dict):
            actor = (
                _optional_text(user_identity.get("arn"))
                or _optional_text(user_identity.get("userName"))
                or _optional_text(user_identity.get("principalId"))
            )

        return NormalizedEvent(
            timestamp=timestamp,
            raw_payload=line,
            line_number=line_num,
            actor=actor,
            source_ip=_optional_text(data.get("sourceIPAddress")),
            region=_optional_text(data.get("awsRegion")),
            event_name=_optional_text(data.get("eventName")),
            event_source=_optional_text(data.get("eventSource")),
        )
