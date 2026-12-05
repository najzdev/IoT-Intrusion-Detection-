"""Edge-case tests for the dependency-free core (schema, devices, adapters).

Complements test_adapters.py. Run: python3 -m pytest tests -q
"""

import csv
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from iot_ids import adapters, devices, schema, synthetic  # noqa: E402


# ------------------------------------------------------------------ schema
def test_class_index_matches_class_order():
    assert schema.CLASS_INDEX == {"Normal": 0, "DDoS": 1, "Scan": 2, "Intrusion": 3}
    assert [schema.CLASSES[i] for i in schema.CLASS_INDEX.values()] == schema.CLASSES


def test_every_ton_iot_type_maps_to_a_known_class():
    assert set(schema.TON_IOT_TYPE_TO_CLASS.values()) <= set(schema.CLASSES)


def test_ton_iot_class_normalises_input():
    assert schema.ton_iot_class("  Normal ") == "Normal"
    assert schema.ton_iot_class("SCANNING") == "Scan"


def test_ton_iot_class_unknown_or_missing_defaults_to_intrusion():
    assert schema.ton_iot_class("some_new_attack") == "Intrusion"
    assert schema.ton_iot_class("") == "Intrusion"
    assert schema.ton_iot_class(None) == "Intrusion"


@pytest.mark.parametrize("label,expected", [
    ("BenignTraffic", "Normal"),
    ("  benigntraffic ", "Normal"),
    ("DoS-UDP_Flood", "DDoS"),
    ("Mirai-udpplain", "DDoS"),
    ("Recon-OSScan", "Scan"),
    ("Recon-PingSweep", "Scan"),
    ("vulnerabilityscan", "Scan"),
    ("XSS", "Intrusion"),
    ("CommandInjection", "Intrusion"),
    ("DictionaryBruteForce", "Intrusion"),
    ("MITM-ArpSpoofing", "Intrusion"),
    ("DNS_Spoofing", "Intrusion"),
    ("", "Intrusion"),
    (None, "Intrusion"),
])
def test_ciciot_class_labels(label, expected):
    assert schema.ciciot_class(label) == expected


def test_numeric_features_cover_int_and_float_fields():
    assert schema.NUMERIC_FEATURES == schema.INT_FIELDS + schema.FLOAT_FIELDS
    assert not set(schema.CATEGORICAL_FEATURES) & set(schema.NUMERIC_FEATURES)


# ----------------------------------------------------------------- devices
@pytest.mark.parametrize("ip,private", [
    ("192.168.1.10", True),
    ("10.0.0.1", True),
    ("172.16.5.4", True),
    ("8.8.8.8", False),
    ("fd00::1", True),
    ("2001:4860:4860::8888", False),
    ("not-an-ip", False),
    ("", False),
])
def test_is_private(ip, private):
    assert devices.is_private(ip) is private


@pytest.mark.parametrize("ip", [None, "", "   ", "-", "0.0.0.0"])
def test_device_for_missing_ip_is_unknown(ip):
    assert devices.device_for_ip(ip) == ("unknown", "unknown")


def test_device_for_ip_strips_whitespace():
    assert devices.device_for_ip(" 192.168.1.33 ") == devices.device_for_ip("192.168.1.33")


def test_device_for_private_ipv6_uses_numeric_suffix():
    device_id, dtype = devices.device_for_ip("fd00::1")
    assert dtype in devices.DEVICE_TYPES
    prefix, suffix = device_id.rsplit("-", 1)
    assert prefix == dtype and len(suffix) == 4 and suffix.isdigit()


def test_device_types_are_spread_over_a_subnet():
    types = {devices.device_for_ip(f"192.168.1.{i}")[1] for i in range(1, 255)}
    assert len(types) >= len(devices.DEVICE_TYPES) - 1


# ------------------------------------------------------ adapter helpers
@pytest.mark.parametrize("value,expected", [
    ("3.5", 3.5), (" 7 ", 7.0), (4, 4.0), (None, 0.0), ("", 0.0), ("-", 0.0),
    ("nan", 0.0), ("NaN", 0.0), ("inf", 0.0), ("-inf", 0.0), ("Infinity", 0.0), ("abc", 0.0),
])
def test_num_parsing(value, expected):
    assert adapters._num(value) == expected


def test_num_custom_default():
    assert adapters._num("-", default=-1.0) == -1.0


def test_int_truncates_floats():
    assert adapters._int("80.9") == 80
    assert adapters._int("-") == 0


def test_str_defaults():
    assert adapters._str(None) == "-"
    assert adapters._str("   ") == "-"
    assert adapters._str("  x ") == "x"
    assert adapters._str("", default="") == ""


# ------------------------------------------------------- TON_IoT adapter
def test_ton_iot_adapter_fills_every_canonical_field():
    row = {c: "-" for c in synthetic.TON_IOT_COLUMNS}
    row.update(src_ip="10.0.0.5", dst_ip="192.168.1.20", type="normal")
    ev = adapters.ton_iot(row)
    for f in schema.STRING_FIELDS:
        assert f in ev
    for f in schema.INT_FIELDS:
        assert isinstance(ev[f], int)
    for f in schema.FLOAT_FIELDS:
        assert isinstance(ev[f], float)
    assert ev["dataset"] == "ton_iot" and ev["true_class"] == "Normal"


def test_ton_iot_adapter_missing_type_is_normal():
    ev = adapters.ton_iot({"src_ip": "1.2.3.4", "dst_ip": "192.168.1.9"})
    assert ev["label_raw"] == "normal" and ev["true_class"] == "Normal"


def test_ton_iot_adapter_external_destination():
    ev = adapters.ton_iot({"src_ip": "192.168.1.9", "dst_ip": "8.8.8.8", "type": "normal"})
    assert (ev["device_id"], ev["device_type"]) == ("internet", "external")


# ---------------------------------------------------- CICIoT2023 adapter
def _cic_row(**overrides):
    row = {"flow_duration": "0.1", "Header_Length": "40", "Protocol Type": "6", "TCP": "0", "UDP": "0",
           "ICMP": "0", "HTTP": "0", "HTTPS": "0", "DNS": "0", "syn_flag_number": "0",
           "ack_flag_number": "0", "rst_flag_number": "0", "Tot sum": "100", "Number": "2",
           "Tot size": "50", "label": "BenignTraffic"}
    row.update(overrides)
    return row


@pytest.mark.parametrize("flags,proto", [
    ({"TCP": "1"}, "tcp"), ({"UDP": "1"}, "udp"), ({"ICMP": "1"}, "icmp"), ({}, "other"),
])
def test_ciciot_protocol(flags, proto):
    assert adapters.ciciot2023(_cic_row(**flags))["proto"] == proto


@pytest.mark.parametrize("flags,state", [
    ({"rst_flag_number": "1", "syn_flag_number": "1"}, "REJ"),
    ({"syn_flag_number": "1"}, "S0"),
    ({"syn_flag_number": "1", "ack_flag_number": "1"}, "SF"),
    ({}, "SF"),
])
def test_ciciot_conn_state(flags, state):
    assert adapters.ciciot2023(_cic_row(TCP="1", **flags))["conn_state"] == state


def test_ciciot_service_ports():
    https = adapters.ciciot2023(_cic_row(HTTPS="1"))
    assert https["service"] == "ssl" and https["dst_port"] == 443
    assert adapters.ciciot2023(_cic_row(DNS="1"))["dst_port"] == 53
    no_service = adapters.ciciot2023(_cic_row())
    assert no_service["service"] == "-" and 1024 <= no_service["dst_port"] <= 65535


def test_ciciot_source_ip_depends_on_class():
    benign = adapters.ciciot2023(_cic_row(label="BenignTraffic"))
    attack = adapters.ciciot2023(_cic_row(label="DDoS-ICMP_Flood"))
    assert benign["src_ip"].startswith("192.168.1.")
    assert attack["src_ip"].startswith("10.")
    for ev in (benign, attack):
        assert ev["dst_ip"] in adapters._VICTIMS
        assert ev["device_type"] in devices.DEVICE_TYPES


def test_ciciot_accepts_capitalised_label_column():
    row = _cic_row()
    del row["label"]
    row["Label"] = "Recon-PortScan"
    assert adapters.ciciot2023(row)["true_class"] == "Scan"


# ----------------------------------------------- dataset detection / IO
def test_detect_dataset_variants():
    assert adapters.detect_dataset([" src_ip ", "dst_ip", "type", "proto"]) == "ton_iot"
    assert adapters.detect_dataset(["Protocol Type", "label"]) == "ciciot2023"


def test_detect_dataset_rejects_unknown_header():
    with pytest.raises(ValueError):
        adapters.detect_dataset(["foo", "bar"])


def test_expand_paths_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        adapters.expand_paths(str(tmp_path / "nothing*.csv"))


def test_expand_paths_directory_is_recursive_and_sorted(tmp_path):
    (tmp_path / "b").mkdir()
    for p in (tmp_path / "z.csv", tmp_path / "a.csv", tmp_path / "b" / "c.csv"):
        p.write_text("x\n")
    (tmp_path / "ignore.txt").write_text("x\n")
    files = adapters.expand_paths(str(tmp_path))
    assert files == sorted(files) and len(files) == 3
    assert all(f.endswith(".csv") for f in files)


def test_iter_events_over_directory_keeps_a_global_index(tmp_path):
    for name in ("part1.csv", "part2.csv"):
        synthetic.generate(str(tmp_path / name), rows=200, seed=7)
    events = list(adapters.iter_events(str(tmp_path)))
    assert [i for i, _, _ in events] == list(range(400))


def test_iter_events_forced_dataset(tmp_path):
    path = tmp_path / "cic.csv"
    row = _cic_row(TCP="1", label="DDoS-SYN_Flood")
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(row))
        w.writeheader()
        w.writerow(row)
    (_, raw, ev), = adapters.iter_events(str(path), dataset="ciciot2023")
    assert raw["label"] == "DDoS-SYN_Flood" and ev["true_class"] == "DDoS"


def test_bootstrap_split_is_exactly_30_percent():
    picked = [i for i in range(1000) if adapters.is_bootstrap_row(i)]
    assert len(picked) == 300
    assert picked[:4] == [0, 1, 2, 10]
