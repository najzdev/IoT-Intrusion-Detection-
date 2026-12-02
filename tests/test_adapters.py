"""Unit tests for the dependency-free part (run: python3 -m pytest tests -q)."""

import csv
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from iot_ids import adapters, devices, schema, synthetic  # noqa: E402


def test_ton_iot_class_mapping():
    assert schema.ton_iot_class("normal") == "Normal"
    assert schema.ton_iot_class("DDoS") == "DDoS"
    assert schema.ton_iot_class("dos") == "DDoS"
    assert schema.ton_iot_class("scanning") == "Scan"
    for t in ("injection", "xss", "password", "backdoor", "ransomware", "mitm"):
        assert schema.ton_iot_class(t) == "Intrusion"


def test_ciciot_class_mapping():
    assert schema.ciciot_class("BenignTraffic") == "Normal"
    assert schema.ciciot_class("DDoS-SYN_Flood") == "DDoS"
    assert schema.ciciot_class("Mirai-greeth_flood") == "DDoS"
    assert schema.ciciot_class("Recon-PortScan") == "Scan"
    assert schema.ciciot_class("VulnerabilityScan") == "Scan"
    assert schema.ciciot_class("SqlInjection") == "Intrusion"


def test_device_mapping_is_stable():
    a = devices.device_for_ip("192.168.1.33")
    assert a == devices.device_for_ip("192.168.1.33")
    assert a[1] in devices.DEVICE_TYPES and a[0].endswith("-33")
    assert devices.device_for_ip("8.8.8.8") == ("internet", "external")
    assert devices.device_for_ip("-") == ("unknown", "unknown")


def test_ton_iot_adapter_cleans_missing_values():
    row = {c: "-" for c in synthetic.TON_IOT_COLUMNS}
    row.update(src_ip="10.0.0.5", dst_ip="192.168.1.20", dst_port="80", proto="TCP",
               src_bytes="120", duration="0.5", type="scanning")
    ev = adapters.ton_iot(row)
    assert ev["true_class"] == "Scan"
    assert ev["proto"] == "tcp"
    assert ev["src_bytes"] == 120.0 and ev["dst_bytes"] == 0.0 and ev["http_status_code"] == 0
    assert ev["dst_port"] == 80 and isinstance(ev["dst_port"], int)
    assert ev["device_type"] in devices.DEVICE_TYPES


def test_ciciot_adapter():
    row = {"flow_duration": "0.2", "Header_Length": "54", "Protocol Type": "6", "TCP": "1", "UDP": "0",
           "ICMP": "0", "HTTP": "1", "syn_flag_number": "1", "ack_flag_number": "0", "rst_flag_number": "0",
           "Tot sum": "600", "Number": "9.5", "Tot size": "60", "label": "DDoS-SYN_Flood"}
    ev = adapters.ciciot2023(row)
    assert ev["true_class"] == "DDoS" and ev["proto"] == "tcp" and ev["service"] == "http"
    assert ev["conn_state"] == "S0" and ev["dst_port"] == 80
    assert ev == adapters.ciciot2023(dict(row))  # deterministic


def test_detect_dataset():
    assert adapters.detect_dataset(synthetic.TON_IOT_COLUMNS) == "ton_iot"
    assert adapters.detect_dataset(["flow_duration", "Tot sum", "label"]) == "ciciot2023"


def test_synthetic_roundtrip(tmp_path):
    out = synthetic.generate(str(tmp_path / "s.csv"), rows=3000, seed=1)
    with open(out) as fh:
        assert next(csv.reader(fh)) == synthetic.TON_IOT_COLUMNS
    events = list(adapters.iter_events(out))
    assert len(events) == 3000
    assert {e["true_class"] for _, _, e in events} <= set(schema.CLASSES)
    boot = [i for i, _, _ in events if adapters.is_bootstrap_row(i)]
    assert 0.25 < len(boot) / len(events) < 0.35
