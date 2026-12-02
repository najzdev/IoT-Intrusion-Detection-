"""Real-time IDS pipeline (Spark Structured Streaming).

Kafka `flux_reseau` is consumed by two independent streaming queries:

  Q1  bronze_raw      Kafka -> BRONZE Hudi  (raw, unaltered JSON + Kafka metadata)
  Q2  silver_gold     Kafka -> parse/clean -> MLlib Random Forest scoring
                        -> SILVER Hudi      (structured events + prediction, upsert on event_id)
                        -> PostgreSQL security_alerts (every predicted attack)
                        -> GOLD Hudi        attacks_by_type / attacks_by_device (1-minute windows)
                        -> PostgreSQL gold_* tables (serving layer for Grafana)

Gold is recomputed from Silver for the minute windows touched by the batch, so
it is a deterministic function of Silver: replays and retries are idempotent.
"""

import os
import time
from datetime import datetime, timezone

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from common import (BRONZE_PATH, CHECKPOINTS, GOLD_DEVICE_PATH, GOLD_TYPE_PATH, KAFKA_BOOTSTRAP,
                    KAFKA_TOPIC, SILVER_PATH, ModelRegistry, get_spark, hudi_write, log,
                    parse_kafka, pg_conn, pg_upsert, score)

TRIGGER = f"{os.getenv('TRIGGER_SECONDS', '10')} seconds"
MAX_OFFSETS = os.getenv("MAX_OFFSETS_PER_TRIGGER", "20000")

SILVER_COLUMNS = [
    "event_id", "event_ts", "event_date", "window_start", "ingest_ts", "dataset", "orig_ts",
    "src_ip", "src_port", "dst_ip", "dst_port", "device_id", "device_type",
    "proto", "service", "conn_state", "duration", "src_bytes", "dst_bytes", "missed_bytes",
    "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes", "dns_qtype", "dns_rcode",
    "http_request_body_len", "http_response_body_len", "http_status_code",
    "total_bytes", "bytes_ratio", "bytes_per_pkt", "pkts_per_sec",
    "label_raw", "true_class", "predicted_class", "confidence", "model_version",
    "kafka_partition", "kafka_offset",
]

ALERT_COLUMNS = [
    "event_id", "event_ts", "src_ip", "src_port", "dst_ip", "dst_port", "device_id",
    "device_type", "proto", "service", "conn_state", "predicted_class", "confidence",
    "true_class", "label_raw", "model_version", "total_bytes",
]

GOLD_TYPE_COLUMNS = ["window_start", "attack_type", "event_count", "total_bytes",
                     "avg_confidence", "correct_count", "devices_targeted", "unique_sources"]
GOLD_DEVICE_COLUMNS = ["window_start", "device_id", "device_type", "attack_type", "event_count",
                       "total_bytes", "max_confidence", "unique_sources", "last_seen"]


# ------------------------------------------------------------------ Bronze
def write_bronze(batch_df: DataFrame, batch_id: int):
    bronze = (batch_df
              .select(F.concat_ws("-", "topic", "partition", "offset").alias("bronze_key"),
                      F.col("key").cast("string").alias("kafka_key"),
                      F.col("value").cast("string").alias("raw_value"),
                      "topic", "partition", "offset",
                      F.col("timestamp").alias("kafka_ts"))
              .withColumn("ingest_ts", F.current_timestamp())
              .withColumn("ingest_date", F.date_format("kafka_ts", "yyyy-MM-dd")))
    # Raw landing zone: append-only insert, duplicates are removed in Silver.
    hudi_write(bronze, BRONZE_PATH, "bronze_flux_reseau_raw", key="bronze_key",
               precombine="kafka_ts", partition="ingest_date", operation="insert")


# ------------------------------------------------------- alerts -> Postgres
def _alerts_partition(rows):
    rows = [tuple(r[c] for c in ALERT_COLUMNS) for r in rows]
    if not rows:
        return
    with pg_conn() as conn:
        pg_upsert(conn, "security_alerts", ALERT_COLUMNS, rows, ["event_id"], do_nothing=True)


# -------------------------------------------------------------------- Gold
def refresh_gold(spark, min_window, dates):
    silver = (spark.read.format("hudi").load(SILVER_PATH)
              .where(F.col("event_date").isin(dates) & (F.col("window_start") >= F.lit(min_window))))

    by_type = (silver.groupBy("window_start", F.col("predicted_class").alias("attack_type"))
               .agg(F.count("*").alias("event_count"),
                    F.sum("total_bytes").cast("long").alias("total_bytes"),
                    F.round(F.avg("confidence"), 4).alias("avg_confidence"),
                    F.sum(F.when(F.col("predicted_class") == F.col("true_class"), 1).otherwise(0))
                     .alias("correct_count"),
                    F.approx_count_distinct("device_id").alias("devices_targeted"),
                    F.approx_count_distinct("src_ip").alias("unique_sources"))
               .withColumn("window_date", F.date_format("window_start", "yyyy-MM-dd"))
               .withColumn("gold_key", F.concat_ws("|", F.date_format("window_start", "yyyy-MM-dd'T'HH:mm"),
                                                   "attack_type"))
               .withColumn("updated_at", F.current_timestamp())
               .cache())

    by_device = (silver.where(F.col("predicted_class") != "Normal")
                 .groupBy("window_start", "device_id", "device_type",
                          F.col("predicted_class").alias("attack_type"))
                 .agg(F.count("*").alias("event_count"),
                      F.sum("total_bytes").cast("long").alias("total_bytes"),
                      F.max("confidence").alias("max_confidence"),
                      F.approx_count_distinct("src_ip").alias("unique_sources"),
                      F.max("event_ts").alias("last_seen"))
                 .withColumn("window_date", F.date_format("window_start", "yyyy-MM-dd"))
                 .withColumn("gold_key", F.concat_ws("|", F.date_format("window_start", "yyyy-MM-dd'T'HH:mm"),
                                                     "device_id", "attack_type"))
                 .withColumn("updated_at", F.current_timestamp())
                 .cache())

    hudi_write(by_type, GOLD_TYPE_PATH, "gold_attacks_by_type", key="gold_key",
               precombine="updated_at", partition="window_date")
    if not by_device.isEmpty():
        hudi_write(by_device, GOLD_DEVICE_PATH, "gold_attacks_by_device", key="gold_key",
                   precombine="updated_at", partition="window_date")

    type_rows = [tuple(r[c] for c in GOLD_TYPE_COLUMNS) for r in by_type.select(GOLD_TYPE_COLUMNS).collect()]
    dev_rows = [tuple(r[c] for c in GOLD_DEVICE_COLUMNS) for r in by_device.select(GOLD_DEVICE_COLUMNS).collect()]
    with pg_conn() as conn:
        pg_upsert(conn, "gold_attacks_by_type", GOLD_TYPE_COLUMNS, type_rows, ["window_start", "attack_type"])
        pg_upsert(conn, "gold_attacks_by_device", GOLD_DEVICE_COLUMNS, dev_rows,
                  ["window_start", "device_id", "attack_type"])
    by_type.unpersist()
    by_device.unpersist()
    return len(type_rows), len(dev_rows)


# ------------------------------------------------- Silver + ML + Gold batch
def make_silver_gold_handler(spark, registry: ModelRegistry):
    def handle(batch_df: DataFrame, batch_id: int):
        t0 = time.time()
        events = parse_kafka(batch_df).cache()
        n = events.count()
        if n == 0:
            events.unpersist()
            return
        model, version = registry.get()
        scored = score(model, version, events).select(SILVER_COLUMNS).cache()

        # SILVER: structured + classified traffic (upsert => idempotent on replay)
        hudi_write(scored, SILVER_PATH, "silver_network_events", key="event_id",
                   precombine="ingest_ts", partition="event_date")

        # Real-time alerts for the SOC
        scored.where(F.col("predicted_class") != "Normal").select(ALERT_COLUMNS).foreachPartition(_alerts_partition)

        # GOLD for every minute window touched by this batch
        stats = scored.agg(
            F.min("window_start").alias("min_ws"),
            F.collect_set("event_date").alias("dates"),
            F.sum(F.when(F.col("predicted_class") != "Normal", 1).otherwise(0)).alias("attacks"),
            F.avg(F.col("ingest_ts").cast("double") - F.col("event_ts").cast("double")).alias("lag_s"),
        ).first()
        g_type, g_dev = refresh_gold(spark, stats["min_ws"], stats["dates"])

        elapsed = time.time() - t0
        with pg_conn() as conn:
            pg_upsert(conn, "pipeline_metrics",
                      ["batch_id", "processed_at", "events", "attacks", "ingest_lag_s",
                       "batch_seconds", "model_version"],
                      [(batch_id, datetime.now(timezone.utc), n, int(stats["attacks"] or 0),
                        float(stats["lag_s"] or 0), elapsed, version)],
                      ["batch_id"])
        log.info("batch %d: %d events, %d attacks, model=%s, gold rows=%d/%d, %.1fs",
                 batch_id, n, stats["attacks"] or 0, version, g_type, g_dev, elapsed)
        scored.unpersist()
        events.unpersist()

    return handle


def main():
    spark = get_spark("iot-ids-streaming")
    registry = ModelRegistry()
    registry.get(wait=True)

    kafka = (spark.readStream.format("kafka")
             .option("kafka.bootstrap.servers", KAFKA_BOOTSTRAP)
             .option("subscribe", KAFKA_TOPIC)
             .option("startingOffsets", "earliest")
             .option("maxOffsetsPerTrigger", MAX_OFFSETS)
             .option("failOnDataLoss", "false")
             .load())

    bronze_q = (kafka.writeStream.queryName("bronze_raw")
                .foreachBatch(write_bronze)
                .option("checkpointLocation", f"{CHECKPOINTS}/bronze_raw")
                .trigger(processingTime=TRIGGER)
                .start())

    silver_q = (kafka.writeStream.queryName("silver_gold_detect")
                .foreachBatch(make_silver_gold_handler(spark, registry))
                .option("checkpointLocation", f"{CHECKPOINTS}/silver_gold_detect")
                .trigger(processingTime=TRIGGER)
                .start())

    log.info("streaming queries started: %s, %s (trigger %s)", bronze_q.name, silver_q.name, TRIGGER)
    spark.streams.awaitAnyTermination()


if __name__ == "__main__":
    main()
