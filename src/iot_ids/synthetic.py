"""Generate a TON_IoT-format network CSV so the whole stack runs offline.

The file has exactly the TON_IoT `train_test_network.csv` columns, so the real
dataset can replace it with no code change. Traffic is written as a timeline:
benign background traffic with attack *campaigns* (DDoS, scans, intrusions)
aimed at specific IoT devices, which makes the live dashboard realistic.

Usage: python -m iot_ids.synthetic --out data/sample/ton_iot_sample.csv --rows 120000
"""

import argparse
import csv
import os
import random

TON_IOT_COLUMNS = [
    "ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service", "duration",
    "src_bytes", "dst_bytes", "conn_state", "missed_bytes", "src_pkts", "src_ip_bytes",
    "dst_pkts", "dst_ip_bytes", "dns_query", "dns_qclass", "dns_qtype", "dns_rcode",
    "dns_AA", "dns_RD", "dns_RA", "dns_rejected", "ssl_version", "ssl_cipher",
    "ssl_resumed", "ssl_established", "ssl_subject", "ssl_issuer", "http_trans_depth",
    "http_method", "http_uri", "http_version", "http_request_body_len",
    "http_response_body_len", "http_status_code", "http_user_agent",
    "http_orig_mime_types", "http_resp_mime_types", "weird_name", "weird_addl",
    "weird_notice", "label", "type",
]

IOT_HOSTS = [f"192.168.1.{i}" for i in range(20, 60)]
CLIENTS = [f"192.168.1.{i}" for i in range(100, 140)]
INTERNET = ["52.28.14.9", "151.101.1.69", "142.250.74.78", "104.16.85.20", "13.107.42.14"]
ATTACKERS = [f"10.{a}.{b}.{c}" for a, b, c in [(0, 3, 7), (0, 9, 66), (1, 2, 3), (2, 44, 10), (3, 1, 200)]]


def _base(rng, ts):
    r = {c: "-" for c in TON_IOT_COLUMNS}
    r.update({
        "ts": str(ts), "missed_bytes": "0", "dns_qclass": "0", "dns_qtype": "0",
        "dns_rcode": "0", "dns_AA": "F", "dns_RD": "F", "dns_RA": "F", "dns_rejected": "F",
        "ssl_resumed": "-", "ssl_established": "-", "http_trans_depth": "-",
        "http_request_body_len": "0", "http_response_body_len": "0", "http_status_code": "0",
        "weird_notice": "F",
    })
    return r


def normal(rng, ts):
    r = _base(rng, ts)
    kind = rng.choices(["dns", "mqtt", "https", "http", "ntp"], [30, 30, 25, 10, 5])[0]
    iot = rng.choice(IOT_HOSTS)
    if kind == "dns":
        r.update(src_ip=iot, dst_ip="192.168.1.1", dst_port="53", proto="udp", service="dns",
                 conn_state="SF", dns_query="api.iot-cloud.example", dns_qclass="1",
                 dns_qtype=str(rng.choice([1, 28])), dns_RD="T", dns_RA="T")
        sb, db, sp, dp, dur = rng.randint(30, 80), rng.randint(60, 300), 1, 1, rng.uniform(0.001, 0.08)
    elif kind == "mqtt":
        r.update(src_ip=iot, dst_ip="192.168.1.10", dst_port=rng.choice(["1883", "8883"]),
                 proto="tcp", service="-", conn_state=rng.choice(["SF", "SF", "S1", "OTH"]))
        sb, db = rng.randint(80, 2000), rng.randint(40, 600)
        sp, dp, dur = rng.randint(3, 30), rng.randint(2, 20), rng.uniform(0.5, 60)
    elif kind == "https":
        r.update(src_ip=rng.choice(CLIENTS + IOT_HOSTS), dst_ip=rng.choice(INTERNET + IOT_HOSTS),
                 dst_port="443", proto="tcp", service="ssl", conn_state="SF",
                 ssl_version="TLSv12", ssl_established="T")
        sb, db = rng.randint(500, 20000), rng.randint(2000, 400000)
        sp, dp, dur = rng.randint(8, 80), rng.randint(8, 300), rng.uniform(0.2, 30)
    elif kind == "http":
        r.update(src_ip=rng.choice(CLIENTS), dst_ip=rng.choice(IOT_HOSTS), dst_port="80",
                 proto="tcp", service="http", conn_state="SF", http_method="GET",
                 http_uri="/status", http_status_code="200", http_version="1.1",
                 http_response_body_len=str(rng.randint(200, 5000)))
        sb, db = rng.randint(200, 900), rng.randint(500, 8000)
        sp, dp, dur = rng.randint(4, 12), rng.randint(4, 20), rng.uniform(0.01, 2)
    else:
        r.update(src_ip=iot, dst_ip="192.168.1.1", dst_port="123", proto="udp", service="-",
                 conn_state="SF")
        sb, db, sp, dp, dur = 48, 48, 1, 1, rng.uniform(0.001, 0.05)
    r["src_port"] = str(rng.randint(1024, 65535))
    return _fill(r, sb, db, sp, dp, dur, "0", "normal")


def ddos(rng, ts, victim, kind):
    r = _base(rng, ts)
    proto = rng.choices(["tcp", "udp", "icmp"], [60, 30, 10])[0]
    src = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" \
        if kind == "ddos" else rng.choice(ATTACKERS)
    r.update(src_ip=src, src_port=str(rng.randint(1024, 65535)), dst_ip=victim,
             dst_port=rng.choice(["80", "80", "443", "1883", "0"]), proto=proto,
             service="http" if rng.random() < 0.3 else "-",
             conn_state=rng.choice(["S0", "S0", "S0", "REJ", "OTH", "SH"]))
    sb = rng.randint(0, 120)
    db = 0 if rng.random() < 0.85 else rng.randint(0, 60)
    return _fill(r, sb, db, rng.randint(1, 4), rng.randint(0, 1), rng.uniform(0, 0.004), "1", kind)


def scanning(rng, ts, victim, attacker):
    r = _base(rng, ts)
    r.update(src_ip=attacker, src_port=str(rng.randint(30000, 65535)), dst_ip=victim,
             dst_port=str(rng.randint(1, 10000)), proto=rng.choice(["tcp", "tcp", "udp"]),
             service="-", conn_state=rng.choice(["REJ", "S0", "RSTR", "RSTOS0", "OTH"]))
    return _fill(r, 0, 0, rng.randint(1, 2), rng.randint(0, 1), rng.uniform(0, 0.002), "1", "scanning")


def intrusion(rng, ts, victim, attacker):
    r = _base(rng, ts)
    kind = rng.choice(["injection", "xss", "password", "backdoor", "ransomware", "mitm"])
    r.update(src_ip=attacker, src_port=str(rng.randint(1024, 65535)), dst_ip=victim, proto="tcp")
    if kind in ("injection", "xss"):
        r.update(dst_port="80", service="http", conn_state="SF", http_method="POST",
                 http_uri="/login.php?id=1%27%20OR%201=1" if kind == "injection" else "/q?<script>",
                 http_status_code=rng.choice(["200", "500", "404"]), http_version="1.1",
                 http_request_body_len=str(rng.randint(300, 6000)),
                 http_response_body_len=str(rng.randint(0, 3000)))
        sb, db = rng.randint(600, 9000), rng.randint(100, 5000)
    elif kind == "password":
        r.update(dst_port=rng.choice(["22", "23", "21"]), service=rng.choice(["ssh", "-", "ftp"]),
                 conn_state=rng.choice(["SF", "RSTO", "S3"]))
        sb, db = rng.randint(300, 2500), rng.randint(200, 2500)
    elif kind == "backdoor":
        r.update(dst_port=rng.choice(["4444", "31337", "1337", "6667"]), service="-",
                 conn_state=rng.choice(["SF", "OTH", "S1"]))
        sb, db = rng.randint(50, 900), rng.randint(5000, 90000)
    elif kind == "ransomware":
        r.update(dst_port="445", service="-", conn_state=rng.choice(["SF", "S1"]))
        sb, db = rng.randint(20000, 300000), rng.randint(1000, 40000)
    else:
        r.update(dst_port=rng.choice(["53", "80", "443"]), proto=rng.choice(["tcp", "udp"]),
                 service=rng.choice(["dns", "http", "ssl"]), conn_state="SF")
        sb, db = rng.randint(60, 4000), rng.randint(60, 9000)
    return _fill(r, sb, db, rng.randint(3, 60), rng.randint(2, 60), rng.uniform(0.05, 25), "1", kind)


def _fill(r, sb, db, sp, dp, dur, label, typ):
    r.update(src_bytes=str(sb), dst_bytes=str(db), src_pkts=str(sp), dst_pkts=str(dp),
             src_ip_bytes=str(sb + 40 * sp), dst_ip_bytes=str(db + 40 * dp),
             duration=f"{dur:.6f}", label=label, type=typ)
    return r


def generate(out: str, rows: int, seed: int = 7):
    rng = random.Random(seed)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    ts = 1556668800  # same epoch range as TON_IoT
    campaign, left = None, 0
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=TON_IOT_COLUMNS)
        w.writeheader()
        for _ in range(rows):
            ts += rng.choice([0, 0, 0, 1])
            if left <= 0 and rng.random() < 0.0006:  # start an attack campaign
                kind = rng.choices(["ddos", "dos", "scanning", "intrusion"], [35, 15, 25, 25])[0]
                campaign = (kind, rng.choice(IOT_HOSTS), rng.choice(ATTACKERS))
                left = rng.randint(400, 2500)
            if campaign and left > 0 and rng.random() < 0.75:
                kind, victim, attacker = campaign
                left -= 1
                if kind in ("ddos", "dos"):
                    row = ddos(rng, ts, victim, kind)
                elif kind == "scanning":
                    row = scanning(rng, ts, rng.choice([victim, rng.choice(IOT_HOSTS)]), attacker)
                else:
                    row = intrusion(rng, ts, victim, attacker)
            else:
                row = normal(rng, ts)
            w.writerow(row)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="data/sample/ton_iot_sample.csv")
    ap.add_argument("--rows", type=int, default=120_000)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    print("wrote", generate(a.out, a.rows, a.seed))


if __name__ == "__main__":
    main()
