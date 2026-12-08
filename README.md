# Real-Time IoT Intrusion Detection System (Big Data streaming)

An end-to-end pipeline that replays a public IoT security dataset (**TON_IoT** or
**CICIoT2023**) as live network traffic. Traffic goes into **Kafka** and is
stored in a **Medallion lakehouse on Apache Hudi**. A **Spark MLlib multiclass
Random Forest** classifies every flow in real time as *Normal / DDoS / Scan /
Intrusion*. **Apache Airflow** retrains the model and writes Spark SQL security
reports on a schedule. A live **Grafana** dashboard shows ongoing attacks and
the IoT devices being targeted.

## In simple words

**What it does:** it watches the network traffic of smart home devices
(cameras, thermostats, fridges…) and spots cyber-attacks **live**. Every
connection is labelled as *Normal*, *DDoS* (flooding a device), *Scan*
(probing for weak spots) or *Intrusion* (trying to break in). A security
dashboard then shows which attacks are happening and which device is being hit.

**How it works:**

1. **Fake live traffic.** A small Python program reads a real cyber-security
   dataset and sends it out one connection at a time, as if it were happening
   now.
2. **Kafka** works like a conveyor belt that carries those messages.
3. **Spark** picks them up every few seconds, cleans them and asks an AI model
   (a **Random Forest**) "is this an attack, and what kind?"
4. **Hudi** stores the data in 3 levels:
   - **Bronze:** raw data, exactly as received
   - **Silver:** cleaned data with the AI's answer
   - **Gold:** totals per attack type and per device
5. **Airflow** is the scheduler. Every hour it writes a security report and
   retrains the AI on the newest traffic. It only keeps the new model if it is
   at least as good as the old one.
6. **Grafana** is the dashboard a security analyst would watch.

**Tools used:** Python · Apache Kafka · Apache Spark (Structured Streaming,
MLlib, Spark SQL) · Apache Hudi · Apache Airflow · PostgreSQL · Grafana ·
Docker Compose.

## Architecture

```mermaid
flowchart LR
  DS[(TON_IoT / CICIoT2023 CSV)] --> P[Python producer<br/>replay @ N ev/s]
  P -->|JSON, key = target device| K[[Kafka topic<br/>flux_reseau]]
  subgraph SS[Spark Structured Streaming]
    K -->|Q1 bronze_raw| B[(BRONZE · Hudi<br/>raw Kafka records)]
    K -->|Q2 silver_gold_detect| C[parse · clean · dedupe]
    C --> RF{{MLlib Random Forest<br/>PipelineModel}}
    RF --> S[(SILVER · Hudi<br/>structured events + prediction)]
    S --> G1[(GOLD · Hudi<br/>attacks by type / min)]
    S --> G2[(GOLD · Hudi<br/>attacks by device / min)]
  end
  RF -->|every attack| PG[(PostgreSQL<br/>serving layer)]
  G1 --> PG
  G2 --> PG
  PG --> GR[Grafana SOC dashboard]
  subgraph AF[Airflow DAG iot_ids_pipeline · hourly]
    R[Spark SQL security report] --> PG
    T[should_retrain → retrain RF on Silver → champion/challenger] -->|promote| M[(model registry)]
  end
  S -.-> R
  S -.-> T
  M -.hot reload.-> RF
```

## Where each requirement is implemented

| Brief | Implementation |
|---|---|
| **1. Producer** replaying CICIoT2023 / TON_IoT | [`producer/producer.py`](producer/producer.py). It reads the CSV(s), converts each row with a dataset adapter ([`src/iot_ids/adapters.py`](src/iot_ids/adapters.py)) and stamps it with the replay time. Throughput is fixed by `--rate`, and `--loop` replays forever. |
| Publish to Kafka topic **`flux_reseau`** | Kafka 3.9 in KRaft mode (no ZooKeeper). The topic has 3 partitions and is created by `kafka-init`. The message key is the target device, so each device's traffic stays ordered. Delivery is idempotent with `acks=all`. |
| **2. Bronze** – raw, unaltered traffic | Query `bronze_raw` → Hudi table `bronze/flux_reseau_raw`. It stores the Kafka record as received (JSON string, which includes the original CSV row in `raw`) plus topic, partition, offset and timestamp. The table is append-only and partitioned by `ingest_date`. |
| **Silver** – cleaned, structured Hudi table, incremental | Query `silver_gold_detect` → Hudi table `silver/network_events`. This step parses the JSON into a typed schema, cleans `-`/NaN/∞/negative values, normalises categories, dedupes on `event_id`, adds features and the model prediction. Writes are an **upsert on `event_id`**, so a replay after a failure is idempotent. Partitioned by `event_date`. |
| **Gold** – aggregated by attack type and target device | Hudi tables `gold/attacks_by_type` and `gold/attacks_by_device`, aggregated per 1-minute window. Each batch **recomputes the touched windows from Silver**, so Gold is a deterministic function of Silver. Gold is mirrored to PostgreSQL for Grafana. |
| **3. Structured Streaming** | [`spark/streaming_pipeline.py`](spark/streaming_pipeline.py). Two queries with Kafka checkpoints and a 10 s trigger (`TRIGGER_SECONDS`). |
| **MLlib multiclass Random Forest** | [`spark/common.py`](spark/common.py) `build_pipeline()` chains `StringIndexer` (proto, service, conn_state), `VectorAssembler` (15 numeric + 4 engineered features) and `RandomForestClassifier`. It uses class weights, 80 trees and depth 12. Every micro-batch is scored, and new models are **hot-reloaded** without restarting. |
| **Spark SQL** background statistics | [`spark/reports.py`](spark/reports.py). Spark SQL over Hudi views computes the class mix, most targeted devices, top attackers, attack surface, a live confusion matrix and accuracy per model version. It also runs a **Hudi incremental query** (rows committed since the last report). |
| **4. Orchestration DAG** | [`airflow/dags/iot_ids_pipeline.py`](airflow/dags/iot_ids_pipeline.py), hourly, in two groups. `security_reporting` runs the Spark SQL report and then alert retention. `model_retraining` runs `should_retrain` (drift: live accuracy < 0.90, or model age > 24 h with ≥ 5k new events), then retrains on Silver, then a champion/challenger check that promotes the candidate only if its F1 on the same test set is not worse. |
| **5. Grafana dashboard** | [`grafana/dashboards/iot_ids.json`](grafana/dashboards/iot_ids.json), provisioned automatically and refreshed every 5 s. It shows KPIs, traffic by detected class, attack mix, **most targeted IoT devices**, a device × attack matrix, a live alert feed, per-device attack timelines, pipeline health, the model registry and the security reports. |

## Run it

Requirements: Docker with Compose v2, about 8 GB of free RAM and 4+ cores.

```bash
cd iot-ids
docker compose up -d --build
```

On first start, `model-bootstrap` generates a synthetic dataset if none is
present (see below), trains the first Random Forest on a deterministic 30 %
split and promotes it. After that the producer and the streaming job start.
The first Gold rows appear about 1–2 minutes after start.

| UI | URL | Login |
|---|---|---|
| Grafana SOC dashboard | http://localhost:3000 | anonymous viewer (admin / admin to edit) |
| Airflow | http://localhost:8080 | admin / admin |
| Spark UI (streaming queries) | http://localhost:4040 | – |
| Kafka UI (optional, `docker compose --profile ui up -d`) | http://localhost:8081 | – |
| PostgreSQL serving DB | localhost:5433, db `iot` | see `.env.example` |

Useful commands:


```bash
make logs          # follow streaming + producer logs
make retrain       # trigger the DAG with {"force_retrain": true}
make report        # trigger the DAG now (Spark SQL report)
make reports-copy  # copy the generated HTML reports to ./reports
make query         # Spark SQL row counts of Bronze / Silver / Gold
make test          # unit tests
make clean         # stop and delete all data (volumes)
```

## Datasets

The default is a **synthetic TON_IoT-format sample** created by
[`src/iot_ids/synthetic.py`](src/iot_ids/synthetic.py), so the stack runs
offline. It has the exact column layout of TON_IoT `train_test_network.csv`:
benign background traffic plus DDoS/DoS, scanning and intrusion campaigns
(injection, XSS, password, backdoor, ransomware, MITM) aimed at specific
devices. Because this data is cleanly separable, the model scores about 99.9 %
on it. Use a real dataset for meaningful numbers.

**TON_IoT** (recommended, because it contains source and destination IPs):
download `Train_Test_Network_dataset/train_test_network.csv` from the
[UNSW TON_IoT page](https://research.unsw.edu.au/projects/toniot-datasets) and
then:

```bash
cp train_test_network.csv data/raw/
echo "DATASET_PATH=/data/raw/train_test_network.csv" >> .env
make clean && docker compose up -d --build
```

**CICIoT2023**: download the CSV files from the
[CIC IoT 2023 page](https://www.unb.ca/cic/datasets/iotdataset-2023.html) into
`data/raw/ciciot2023/` and set `DATASET_PATH=/data/raw/ciciot2023`. All
original columns are kept in Bronze. CICIoT2023 flows have no IP addresses, so
the adapter derives deterministic source and victim IPs and maps the
comparable features (duration, bytes, packets, protocol and service flags).

Label mapping to the 4 target classes ([`src/iot_ids/schema.py`](src/iot_ids/schema.py)):

| Class | TON_IoT `type` | CICIoT2023 `label` |
|---|---|---|
| Normal | normal | BenignTraffic |
| DDoS | ddos, dos | DDoS-\*, DoS-\*, Mirai-\* |
| Scan | scanning | Recon-\*, VulnerabilityScan |
| Intrusion | injection, xss, password, backdoor, ransomware, mitm | SqlInjection, XSS, CommandInjection, Backdoor_Malware, BrowserHijacking, Uploading_Attack, DictionaryBruteForce, MITM-ArpSpoofing, DNS_Spoofing |

**Target device.** The datasets have no device inventory. Every private
destination IP is mapped, deterministically, to one of the TON_IoT testbed
device types (thermostat, fridge, garage door, GPS tracker, Modbus PLC, motion
light, weather station, IP camera). This happens in
[`src/iot_ids/devices.py`](src/iot_ids/devices.py) and gives IDs such as
`thermostat-36`.

## Design notes

- **Exactly-once effect.** Kafka offsets are checkpointed by Structured
  Streaming. Silver writes are an upsert on `event_id`, alerts are inserted
  with `ON CONFLICT DO NOTHING`, and Gold is recomputed from Silver, so a
  retried micro-batch never double-counts. Bronze is the at-least-once raw
  landing zone.
- **No train/serve skew.** Training and streaming share the same
  `clean_events` / `add_features` code and a single `PipelineModel` that holds
  the indexers and the assembler. With `--exclude-bootstrap`, the live stream
  never replays rows that the bootstrap model was trained on.
- **Model registry.** Models are saved under
  `/lakehouse/models/random_forest/<version>/` (with a `metrics.json`) plus a
  `CURRENT` pointer file, and every training run is recorded in the
  `model_registry` table.
- **Serving layer.** Grafana cannot read Hudi, so Spark also writes the Gold
  aggregates and alerts to PostgreSQL. Grafana connects as a read-only role
  (`grafana_ro`).
- **Airflow → Spark.** Batch jobs run in containers of the same Spark image,
  launched through the `DockerOperator` and a
  [docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy).
  Airflow therefore never needs Java or Spark installed, and both share the
  lakehouse volume.

## Project layout

```
docker-compose.yml          whole stack (Kafka, Spark, Postgres, Airflow, Grafana)
docker/spark/Dockerfile     Spark 3.5.3 + Hudi 0.15 + Kafka + JDBC jars
src/iot_ids/                dataset adapters, schema, device mapping, synthetic generator
producer/producer.py        Kafka replay producer
spark/streaming_pipeline.py Bronze / Silver / Gold + real-time scoring
spark/train_model.py        Random Forest training + champion/challenger
spark/reports.py            Spark SQL statistics + HTML report
airflow/dags/               orchestration DAG
sql/                        serving-layer schema + read-only Grafana role
grafana/                    datasource + dashboard provisioning
scripts/                    bootstrap, dashboard generator, lakehouse summary
tests/                      unit tests (adapters, mapping, generator)
```
