"""Dataset adapters: one raw CSV row (dict) -> one canonical event (dict)."""

import csv
import glob
import os
import random
import zlib

from .devices import device_for_ip
from .schema import FLOAT_FIELDS, INT_FIELDS, ciciot_class, ton_iot_class


def _num(value, default=0.0):
    if value is None:
        return default
    s = str(value).strip()
    if s in ("", "-", "nan", "NaN", "inf", "-inf", "Infinity"):
        return default
    try:
        return float(s)
    except ValueError:
        return default


def _int(value, default=0):
    return int(_num(value, default))


def _str(value, default="-"):
    s = "" if value is None else str(value).strip()
    return s if s else default


def _finish(ev: dict) -> dict:
    for f in INT_FIELDS:
        ev[f] = _int(ev.get(f))
    for f in FLOAT_FIELDS:
        ev[f] = round(_num(ev.get(f)), 6)
    ev["device_id"], ev["device_type"] = device_for_ip(ev["dst_ip"])
    return ev


# ----------------------------------------------------------------- TON_IoT
def ton_iot(row: dict) -> dict:
    attack_type = _str(row.get("type"), "normal").lower()
    ev = {
        "dataset": "ton_iot",
        "orig_ts": _str(row.get("ts"), ""),
        "src_ip": _str(row.get("src_ip")),
        "dst_ip": _str(row.get("dst_ip")),
        "src_port": row.get("src_port"),
        "dst_port": row.get("dst_port"),
        "proto": _str(row.get("proto")).lower(),
        "service": _str(row.get("service")).lower(),
        "conn_state": _str(row.get("conn_state")).upper(),
        "duration": row.get("duration"),
        "src_bytes": row.get("src_bytes"),
        "dst_bytes": row.get("dst_bytes"),
        "missed_bytes": row.get("missed_bytes"),
        "src_pkts": row.get("src_pkts"),
        "dst_pkts": row.get("dst_pkts"),
        "src_ip_bytes": row.get("src_ip_bytes"),
        "dst_ip_bytes": row.get("dst_ip_bytes"),
        "dns_qtype": row.get("dns_qtype"),
        "dns_rcode": row.get("dns_rcode"),
        "http_request_body_len": row.get("http_request_body_len"),
        "http_response_body_len": row.get("http_response_body_len"),
        "http_status_code": row.get("http_status_code"),
        "label_raw": attack_type,
        "true_class": ton_iot_class(attack_type),
    }
    return _finish(ev)


# -------------------------------------------------------------- CICIoT2023
# CICIoT2023 rows are flow statistics without IP addresses. We keep every
# original column in the `raw` payload (Bronze) and map the comparable ones to
# the canonical schema. Source/destination IPs are synthesised deterministically
# from the row so that the dashboard can still show targeted devices.
_CIC_SERVICES = [("HTTPS", "ssl", 443), ("HTTP", "http", 80), ("DNS", "dns", 53),
                 ("SSH", "ssh", 22), ("Telnet", "telnet", 23), ("SMTP", "smtp", 25),
                 ("IRC", "irc", 6667), ("DHCP", "dhcp", 67)]
_VICTIMS = [f"192.168.1.{i}" for i in range(20, 60)]


def ciciot2023(row: dict) -> dict:
    label = _str(row.get("label") or row.get("Label"), "BenignTraffic")
    cls = ciciot_class(label)
    rnd = random.Random(zlib.crc32(repr(sorted(row.items())).encode()))

    proto = "tcp" if _num(row.get("TCP")) > 0 else "udp" if _num(row.get("UDP")) > 0 else \
        "icmp" if _num(row.get("ICMP")) > 0 else "other"
    service, port = "-", rnd.randint(1024, 65535)
    for col, name, p in _CIC_SERVICES:
        if _num(row.get(col)) > 0:
            service, port = name, p
            break
    if _num(row.get("rst_flag_number")) > 0:
        conn_state = "REJ"
    elif _num(row.get("syn_flag_number")) > 0 and _num(row.get("ack_flag_number")) == 0:
        conn_state = "S0"
    else:
        conn_state = "SF"

    if cls == "Normal":
        src_ip = f"192.168.1.{rnd.randint(60, 120)}"
    else:
        src_ip = f"10.{rnd.randint(0, 3)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
    ev = {
        "dataset": "ciciot2023",
        "orig_ts": "",
        "src_ip": src_ip,
        "dst_ip": rnd.choice(_VICTIMS),
        "src_port": rnd.randint(1024, 65535),
        "dst_port": port,
        "proto": proto,
        "service": service,
        "conn_state": conn_state,
        "duration": row.get("flow_duration"),
        "src_bytes": row.get("Tot sum"),
        "dst_bytes": 0,
        "missed_bytes": 0,
        "src_pkts": row.get("Number"),
        "dst_pkts": 0,
        "src_ip_bytes": row.get("Header_Length"),
        "dst_ip_bytes": row.get("Tot size"),
        "dns_qtype": 0,
        "dns_rcode": 0,
        "http_request_body_len": 0,
        "http_response_body_len": 0,
        "http_status_code": 0,
        "label_raw": label,
        "true_class": cls,
    }
    return _finish(ev)


ADAPTERS = {"ton_iot": ton_iot, "ciciot2023": ciciot2023}


def detect_dataset(header) -> str:
    cols = {c.strip() for c in header}
    if {"src_ip", "dst_ip", "type"} <= cols:
        return "ton_iot"
    if {"flow_duration", "Tot sum"} <= cols or "Protocol Type" in cols:
        return "ciciot2023"
    raise ValueError(f"Unrecognised dataset header: {sorted(cols)[:12]}...")


def expand_paths(path: str):
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "**", "*.csv"), recursive=True))
    else:
        files = sorted(glob.glob(path))
    if not files:
        raise FileNotFoundError(f"No CSV file found at {path}")
    return files


def iter_events(path: str, dataset: str = "auto"):
    """Yield (row_index, raw_row, canonical_event) for every row in the CSV file(s)."""
    idx = 0
    for file in expand_paths(path):
        with open(file, newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.DictReader(fh)
            name = detect_dataset(reader.fieldnames or []) if dataset == "auto" else dataset
            adapter = ADAPTERS[name]
            for row in reader:
                try:
                    ev = adapter(row)
                except Exception:  # malformed row: skip, never crash the replay
                    continue
                yield idx, row, ev
                idx += 1


def is_bootstrap_row(idx: int) -> bool:
    """Deterministic 30 % split used to train the first model.

    The producer can skip these rows (--exclude-bootstrap) so the live stream
    is made of flows the bootstrap model has never seen.
    """
    return idx % 10 < 3
