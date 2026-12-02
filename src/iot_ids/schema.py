"""Canonical event schema, target classes and dataset label mappings.

Every dataset row (TON_IoT or CICIoT2023) is converted by an adapter into the
same canonical event, so Kafka, the lakehouse and the model never depend on
which public dataset is being replayed.
"""

TOPIC = "flux_reseau"

# Multiclass target. The index of each class is the label used by the model.
CLASSES = ["Normal", "DDoS", "Scan", "Intrusion"]
CLASS_INDEX = {c: i for i, c in enumerate(CLASSES)}

# Canonical event fields (besides event_id / event_ts added by the producer).
STRING_FIELDS = [
    "dataset", "orig_ts", "src_ip", "dst_ip", "device_id", "device_type",
    "proto", "service", "conn_state", "label_raw", "true_class",
]
INT_FIELDS = ["src_port", "dst_port", "dns_qtype", "dns_rcode", "http_status_code"]
FLOAT_FIELDS = [
    "duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "dst_pkts",
    "src_ip_bytes", "dst_ip_bytes", "http_request_body_len", "http_response_body_len",
]

# Model inputs.
CATEGORICAL_FEATURES = ["proto", "service", "conn_state"]
NUMERIC_FEATURES = INT_FIELDS + FLOAT_FIELDS
DERIVED_FEATURES = ["total_bytes", "bytes_ratio", "bytes_per_pkt", "pkts_per_sec"]

# --- TON_IoT (network dataset, column `type`) -------------------------------
TON_IOT_TYPE_TO_CLASS = {
    "normal": "Normal",
    "ddos": "DDoS",
    "dos": "DDoS",
    "scanning": "Scan",
    "injection": "Intrusion",
    "xss": "Intrusion",
    "password": "Intrusion",
    "backdoor": "Intrusion",
    "ransomware": "Intrusion",
    "mitm": "Intrusion",
}


def ton_iot_class(attack_type: str) -> str:
    return TON_IOT_TYPE_TO_CLASS.get((attack_type or "").strip().lower(), "Intrusion")


# --- CICIoT2023 (34 fine-grained labels, column `label`) --------------------
def ciciot_class(label: str) -> str:
    lab = (label or "").strip()
    low = lab.lower()
    if low.startswith("benign"):
        return "Normal"
    if low.startswith(("ddos", "dos", "mirai")):
        return "DDoS"
    if low.startswith("recon") or low == "vulnerabilityscan":
        return "Scan"
    # SqlInjection, XSS, CommandInjection, Backdoor_Malware, BrowserHijacking,
    # Uploading_Attack, DictionaryBruteForce, MITM-ArpSpoofing, DNS_Spoofing
    return "Intrusion"
