"""Replay a public IoT security dataset into Kafka as live network traffic.

Every CSV row (TON_IoT or CICIoT2023) becomes one JSON message on the
`flux_reseau` topic:

    {event_id, event_ts, ...canonical fields..., raw: {original CSV row}}

- event_ts is the *replay* time, so the stream behaves like a live capture;
  the dataset timestamp is kept in orig_ts.
- The Kafka key is the target device id, so all traffic aimed at one device
  lands in the same partition (ordered per device).

Examples:
    python -m producer.producer --file data/raw/train_test_network.csv --rate 500 --loop
    python -m producer.producer --rate 2000 --limit 50000      # uses $DATASET_PATH
"""

import argparse
import json
import logging
import os
import signal
import sys
import time
import uuid
from datetime import datetime, timezone

from confluent_kafka import KafkaException, Producer
from confluent_kafka.admin import AdminClient

from iot_ids.adapters import is_bootstrap_row, iter_events

log = logging.getLogger("producer")
_running = True


def _stop(*_):
    global _running
    _running = False


def wait_for_kafka(bootstrap: str, topic: str, timeout: int = 180):
    admin = AdminClient({"bootstrap.servers": bootstrap})
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            md = admin.list_topics(timeout=5)
            if topic in md.topics:
                log.info("Kafka ready, topic %s has %d partitions", topic, len(md.topics[topic].partitions))
                return
            log.info("waiting for topic %s ...", topic)
        except KafkaException as exc:
            log.info("waiting for Kafka (%s)", exc)
        time.sleep(3)
    raise SystemExit(f"Kafka/topic not available after {timeout}s")


def main():
    ap = argparse.ArgumentParser(description="Replay CICIoT2023 / TON_IoT into Kafka")
    ap.add_argument("--file", default=os.getenv("DATASET_PATH", "data/sample/ton_iot_sample.csv"),
                    help="CSV file, glob or directory of CSV files")
    ap.add_argument("--dataset", default=os.getenv("DATASET", "auto"), choices=["auto", "ton_iot", "ciciot2023"])
    ap.add_argument("--bootstrap", default=os.getenv("KAFKA_BOOTSTRAP", "localhost:29092"))
    ap.add_argument("--topic", default=os.getenv("KAFKA_TOPIC", "flux_reseau"))
    ap.add_argument("--rate", type=float, default=300, help="events per second (0 = as fast as possible)")
    ap.add_argument("--limit", type=int, default=0, help="stop after N events (0 = no limit)")
    ap.add_argument("--loop", action="store_true", help="restart from the top when the file ends")
    ap.add_argument("--exclude-bootstrap", action="store_true",
                    help="skip the rows used to train the bootstrap model")
    a = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    wait_for_kafka(a.bootstrap, a.topic)
    producer = Producer({
        "bootstrap.servers": a.bootstrap,
        "client.id": "iot-replay-producer",
        "acks": "all",
        "enable.idempotence": True,
        "linger.ms": 20,
        "compression.type": "lz4",
        "queue.buffering.max.messages": 200_000,
    })

    failures = 0

    def on_delivery(err, _msg):
        nonlocal failures
        if err is not None:
            failures += 1

    sent, last_report, started = 0, time.time(), time.time()
    interval = 1.0 / a.rate if a.rate > 0 else 0.0
    next_send = time.perf_counter()
    loop_no = 0
    while _running:
        loop_no += 1
        log.info("replaying %s (pass %d)", a.file, loop_no)
        for idx, raw, ev in iter_events(a.file, a.dataset):
            if not _running or (a.limit and sent >= a.limit):
                break
            if a.exclude_bootstrap and is_bootstrap_row(idx):
                continue
            ev["event_id"] = str(uuid.uuid4())
            ev["event_ts"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            ev["raw"] = raw
            payload = json.dumps(ev, separators=(",", ":"))
            while True:
                try:
                    producer.produce(a.topic, key=ev["device_id"], value=payload, on_delivery=on_delivery)
                    break
                except BufferError:
                    producer.poll(0.1)
            producer.poll(0)
            sent += 1

            if interval:
                next_send += interval
                delay = next_send - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                elif delay < -1:  # fell behind by >1s: don't burst to catch up
                    next_send = time.perf_counter()

            now = time.time()
            if now - last_report >= 10:
                log.info("sent=%d  rate=%.0f ev/s  delivery_failures=%d",
                         sent, sent / (now - started), failures)
                last_report = now
        if not a.loop or (a.limit and sent >= a.limit):
            break

    producer.flush(30)
    log.info("done: %d events sent, %d delivery failures", sent, failures)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
