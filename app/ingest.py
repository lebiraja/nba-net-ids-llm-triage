"""Suricata EVE JSON ingestion (implemented by T1)."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.models import Alert, AppData

_MAX_LINE_BYTES = 65536


class _BadAlertError(Exception):
    """Internal sentinel for malformed alert lines."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _req_str(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or val == "":
        raise _BadAlertError
    return val


def _opt_str(obj: dict[str, Any], key: str) -> str | None:
    val = obj.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise _BadAlertError
    return val


def _opt_port(obj: dict[str, Any], key: str) -> int | None:
    val = obj.get(key)
    if val is None:
        return None
    if not _is_strict_int(val) or val < 0 or val > 65535:
        raise _BadAlertError
    return val


def _extract_dns_query(dns_obj: Any) -> str | None:
    if dns_obj is None:
        return None
    if not isinstance(dns_obj, dict):
        raise _BadAlertError
    for key in ("query", "queries"):
        if key in dns_obj and dns_obj[key] is not None:
            items = dns_obj[key]
            if not isinstance(items, list):
                raise _BadAlertError
            if items:
                first = items[0]
                if not isinstance(first, dict):
                    raise _BadAlertError
                rrname = first.get("rrname")
                if rrname is not None:
                    if not isinstance(rrname, str):
                        raise _BadAlertError
                    return rrname
    if "rrname" in dns_obj and dns_obj["rrname"] is not None:
        rrname = dns_obj["rrname"]
        if not isinstance(rrname, str):
            raise _BadAlertError
        return rrname
    return None


def _parse_line_with_status(line: str) -> tuple[Alert | None, bool]:
    """Return `(alert, is_bad_line)`. Never raises."""
    try:
        if not isinstance(line, str):
            return None, True
        stripped = line.strip()
        if not stripped:
            return None, False
        if len(stripped.encode("utf-8", errors="replace")) > _MAX_LINE_BYTES:
            return None, True

        ev = json.loads(stripped)
        if not isinstance(ev, dict):
            return None, True

        event_type = ev.get("event_type")
        if event_type != "alert":
            if isinstance(event_type, str) and event_type != "":
                return None, False
            return None, True

        ts = _req_str(ev, "timestamp")
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts_epoch = dt.timestamp()

        src_ip = _req_str(ev, "src_ip")
        dest_ip = _req_str(ev, "dest_ip")
        proto = _req_str(ev, "proto")
        src_port = _opt_port(ev, "src_port")
        dest_port = _opt_port(ev, "dest_port")

        flow_id = ev.get("flow_id")
        if flow_id is not None and not _is_strict_int(flow_id):
            raise _BadAlertError

        alert_obj = ev.get("alert")
        if not isinstance(alert_obj, dict):
            raise _BadAlertError

        signature_id = alert_obj.get("signature_id")
        if not _is_strict_int(signature_id):
            raise _BadAlertError
        signature = _req_str(alert_obj, "signature")

        raw_category = alert_obj.get("category")
        if raw_category is None:
            category = ""
        elif isinstance(raw_category, str):
            category = raw_category
        else:
            raise _BadAlertError

        raw_severity = alert_obj.get("severity")
        if raw_severity is None:
            severity = 3
        elif _is_strict_int(raw_severity) and 1 <= raw_severity <= 255:
            severity = raw_severity
        else:
            raise _BadAlertError

        raw_http = ev.get("http")
        if raw_http is None:
            http_obj: dict[str, Any] = {}
        elif isinstance(raw_http, dict):
            http_obj = raw_http
        else:
            raise _BadAlertError

        app_data = AppData(
            http_url=_opt_str(http_obj, "url"),
            http_user_agent=_opt_str(http_obj, "http_user_agent"),
            http_host=_opt_str(http_obj, "hostname"),
            http_method=_opt_str(http_obj, "http_method"),
            dns_query=_extract_dns_query(ev.get("dns")),
            payload_printable=_opt_str(ev, "payload_printable"),
        )

        alert_id = hashlib.sha256(stripped.encode("utf-8")).hexdigest()
        return (
            Alert(
                id=alert_id,
                ts=ts,
                ts_epoch=ts_epoch,
                src_ip=src_ip,
                src_port=src_port,
                dest_ip=dest_ip,
                dest_port=dest_port,
                proto=proto,
                signature_id=signature_id,
                signature=signature,
                category=category,
                severity=severity,
                flow_id=flow_id,
                app=app_data,
            ),
            False,
        )
    except Exception:
        return None, True


def parse_line(line: str) -> Alert | None:
    """Parse one EVE JSON line into an Alert, or return None if ignored/invalid."""
    alert, _ = _parse_line_with_status(line)
    return alert


def read_new(path: Path, offset: int) -> tuple[list[Alert], int, int]:
    """Read new complete lines from `path` starting at `offset` bytes."""
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            pos = 0 if offset < 0 or size < offset else offset
            if size == pos:
                return [], pos, 0
            f.seek(pos)
            chunk = f.read()
    except FileNotFoundError:
        return [], 0, 0

    last_nl = chunk.rfind(b"\n")
    if last_nl == -1:
        return [], pos, 0

    complete = chunk[: last_nl + 1]
    new_offset = pos + last_nl + 1

    alerts: list[Alert] = []
    bad_lines = 0
    for raw_line in complete.split(b"\n")[:-1]:
        line = raw_line.decode("utf-8", errors="replace")
        alert, is_bad = _parse_line_with_status(line)
        if alert is not None:
            alerts.append(alert)
        elif is_bad:
            bad_lines += 1

    return alerts, new_offset, bad_lines
