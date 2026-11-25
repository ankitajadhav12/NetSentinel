import csv
import io
import json
import re
from datetime import datetime, timezone
from app.services.ip_analyzer import classify_ip_address
from app.utils.validators import validate_ip_address

KV_SRC_RE = re.compile(r"\bSRC=([0-9a-fA-F:.]+)")
KV_DST_RE = re.compile(r"\bDST=([0-9a-fA-F:.]+)")
KV_PROTO_RE = re.compile(r"\bPROTO=([A-Za-z0-9]+)")
KV_SPT_RE = re.compile(r"\bSPT=(\d+)")
KV_DPT_RE = re.compile(r"\bDPT=(\d+)")
KV_LEN_RE = re.compile(r"\bLEN=(\d+)")
SSH_FAIL_RE = re.compile(r"Failed password for .*? from ([0-9a-fA-F:.]+) port (\d+)", re.IGNORECASE)
HTTP_LINE_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})\s*(?:->|to|\s)\s*(\d{1,3}(?:\.\d{1,3}){3})?.*?\"(GET|POST|PUT|DELETE|PATCH|HEAD)\s+[^\"]*\"\s+(\d{3})(?:\s+(\d+))?",
    re.IGNORECASE,
)
ISO_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")


def _parse_timestamp(raw_val) -> datetime:
    if isinstance(raw_val, str) and raw_val.strip():
        text = raw_val.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _parse_int(raw_val, low: int = 0, high: int = 65535) -> int | None:
    if raw_val in (None, ""):
        return None
    try:
        num = int(raw_val)
        return num if low <= num <= high else None
    except (ValueError, TypeError):
        return None


def _infer_direction(src_ip: str, dst_ip: str, explicit=None) -> str:
    if isinstance(explicit, str) and explicit.strip().upper() in {"INBOUND", "OUTBOUND", "INTERNAL"}:
        return explicit.strip().upper()
    src_internal = classify_ip_address(src_ip) in {"PRIVATE", "LOOPBACK"}
    dst_internal = classify_ip_address(dst_ip) in {"PRIVATE", "LOOPBACK"}
    if src_internal and dst_internal:
        return "INTERNAL"
    if not src_internal and dst_internal:
        return "INBOUND"
    return "OUTBOUND"


def _normalize_dict(rec: dict, raw_summary: str) -> dict | str:
    src_ip = str(rec.get("source_ip") or rec.get("src_ip") or rec.get("src") or "").strip()
    dst_ip = str(rec.get("destination_ip") or rec.get("dest_ip") or rec.get("dst_ip") or rec.get("dst") or "10.0.0.1").strip()

    if not validate_ip_address(src_ip):
        return "Invalid or missing source IP address"
    if not validate_ip_address(dst_ip):
        return "Invalid destination IP address"

    status_code = _parse_int(rec.get("status_code") or rec.get("status"), 100, 599)
    action = str(rec.get("action") or "").strip().upper()
    if not action:
        if status_code in {401, 403}:
            action = "FAILED_AUTH"
        elif status_code and status_code >= 400:
            action = "DENY"
        else:
            action = "ALLOW"

    bytes_raw = rec.get("bytes_transferred") or rec.get("bytes") or rec.get("length") or 0
    try:
        bytes_transferred = max(0, int(bytes_raw))
    except (ValueError, TypeError):
        bytes_transferred = 0

    method = rec.get("http_method") or rec.get("method")
    return {
        "timestamp": _parse_timestamp(rec.get("timestamp") or rec.get("time")),
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": _parse_int(rec.get("source_port") or rec.get("src_port") or rec.get("sport")),
        "destination_port": _parse_int(rec.get("destination_port") or rec.get("dest_port") or rec.get("dst_port") or rec.get("dport")),
        "protocol": str(rec.get("protocol") or rec.get("proto") or "TCP").strip().upper()[:16],
        "http_method": str(method).strip().upper()[:12] if method else None,
        "status_code": status_code,
        "bytes_transferred": bytes_transferred,
        "direction": _infer_direction(src_ip, dst_ip, rec.get("direction")),
        "action": action[:24],
        "raw_summary": raw_summary[:240],
    }


def parse_log_payload(content: str, file_format: str) -> dict:
    fmt = file_format.upper()
    events: list[dict] = []
    malformed_samples: list[dict] = []
    malformed = 0
    total = 0

    if fmt == "CSV":
        reader = csv.DictReader(io.StringIO(content))
        for idx, row in enumerate(reader, start=2):
            total += 1
            norm = _normalize_dict({(k or "").strip().lower(): v for k, v in row.items()}, str(row))
            if isinstance(norm, str):
                malformed += 1
                if len(malformed_samples) < 10:
                    malformed_samples.append({"line": idx, "reason": norm})
            else:
                events.append(norm)

    elif fmt == "JSON":
        records = []
        try:
            loaded = json.loads(content)
            if isinstance(loaded, list):
                records = loaded
            elif isinstance(loaded, dict) and isinstance(loaded.get("events"), list):
                records = loaded["events"]
            elif isinstance(loaded, dict):
                records = [loaded]
        except json.JSONDecodeError:
            for idx, line in enumerate(content.splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    malformed += 1
                    total += 1
                    if len(malformed_samples) < 10:
                        malformed_samples.append({"line": idx, "reason": "Malformed JSON line"})

        for idx, rec in enumerate(records, start=1):
            total += 1
            if not isinstance(rec, dict):
                malformed += 1
                continue
            norm = _normalize_dict(rec, json.dumps(rec))
            if isinstance(norm, str):
                malformed += 1
                if len(malformed_samples) < 10:
                    malformed_samples.append({"line": idx, "reason": norm})
            else:
                events.append(norm)

    else:
        for idx, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            total += 1
            ts_match = ISO_TS_RE.match(line)
            ts = _parse_timestamp(ts_match.group(1) if ts_match else None)

            src_m = KV_SRC_RE.search(line)
            if src_m:
                src_ip = src_m.group(1)
                dst_m = KV_DST_RE.search(line)
                dst_ip = dst_m.group(1) if dst_m else "10.0.0.1"
                if not (validate_ip_address(src_ip) and validate_ip_address(dst_ip)):
                    malformed += 1
                    continue
                proto_m = KV_PROTO_RE.search(line)
                spt_m = KV_SPT_RE.search(line)
                dpt_m = KV_DPT_RE.search(line)
                len_m = KV_LEN_RE.search(line)
                events.append({
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": _parse_int(spt_m.group(1) if spt_m else None),
                    "destination_port": _parse_int(dpt_m.group(1) if dpt_m else None),
                    "protocol": proto_m.group(1).upper() if proto_m else "TCP",
                    "http_method": None,
                    "status_code": None,
                    "bytes_transferred": int(len_m.group(1)) if len_m else 0,
                    "direction": _infer_direction(src_ip, dst_ip),
                    "action": "DENY" if re.search(r"\b(DENY|DROP|BLOCK)\b", line, re.I) else "ALLOW",
                    "raw_summary": line[:240],
                })
                continue

            ssh_m = SSH_FAIL_RE.search(line)
            if ssh_m:
                src_ip = ssh_m.group(1)
                dst_m = KV_DST_RE.search(line)
                dst_ip = dst_m.group(1) if dst_m else "10.0.0.5"
                if not validate_ip_address(src_ip):
                    malformed += 1
                    continue
                events.append({
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": _parse_int(ssh_m.group(2)),
                    "destination_port": 22,
                    "protocol": "SSH",
                    "http_method": None,
                    "status_code": 401,
                    "bytes_transferred": 320,
                    "direction": _infer_direction(src_ip, dst_ip),
                    "action": "FAILED_AUTH",
                    "raw_summary": line[:240],
                })
                continue

            http_m = HTTP_LINE_RE.search(line)
            if http_m and validate_ip_address(http_m.group(1)):
                src_ip = http_m.group(1)
                dst_ip = http_m.group(2) if http_m.group(2) and validate_ip_address(http_m.group(2)) else "10.0.0.20"
                status = _parse_int(http_m.group(4), 100, 599)
                events.append({
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": None,
                    "destination_port": 443,
                    "protocol": "HTTPS",
                    "http_method": http_m.group(3).upper(),
                    "status_code": status,
                    "bytes_transferred": int(http_m.group(5)) if http_m.group(5) else 0,
                    "direction": _infer_direction(src_ip, dst_ip),
                    "action": "FAILED_AUTH" if status in {401, 403} else "ALLOW",
                    "raw_summary": line[:240],
                })
                continue

            malformed += 1
            if len(malformed_samples) < 10:
                malformed_samples.append({"line": idx, "reason": "Unrecognized text log format"})

    return {
        "format": fmt,
        "total_records": total,
        "parsed_records": len(events),
        "malformed_records": malformed,
        "events": events,
        "malformed_samples": malformed_samples,
    }
