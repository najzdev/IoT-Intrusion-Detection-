"""Shared Spark helpers: session, lakehouse paths, Hudi writer, parsing,
feature engineering, the Random Forest pipeline, model registry and PostgreSQL sink."""

import json
import logging
import os
import time
from contextlib import contextmanager

from pyspark.ml import Pipeline, PipelineModel
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml.feature import StringIndexer, VectorAssembler
from pyspark.ml.functions import vector_to_array
from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F
from pyspark.sql import types as T

from iot_ids.schema import (CATEGORICAL_FEATURES, CLASS_INDEX, CLASSES, DERIVED_FEATURES,
                            FLOAT_FIELDS, INT_FIELDS, NUMERIC_FEATURES, STRING_FIELDS)

log = logging.getLogger("iot-ids")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

# ------------------------------------------------------------------ paths
LAKEHOUSE = os.getenv("LAKEHOUSE", "/lakehouse")
BRONZE_PATH = f"{LAKEHOUSE}/bronze/flux_reseau_raw"
SILVER_PATH = f"{LAKEHOUSE}/silver/network_events"
GOLD_TYPE_PATH = f"{LAKEHOUSE}/gold/attacks_by_type"
GOLD_DEVICE_PATH = f"{LAKEHOUSE}/gold/attacks_by_device"
CHECKPOINTS = f"{LAKEHOUSE}/_checkpoints"
MODELS_DIR = f"{LAKEHOUSE}/models/random_forest"
REPORTS_DIR = f"{LAKEHOUSE}/reports"

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "flux_reseau")


def get_spark(app: str) -> SparkSession:
    spark = (SparkSession.builder.appName(app)
             .config("spark.serializer", "org.apache.spark.serializer.KryoSerializer")
             .config("spark.sql.extensions", "org.apache.spark.sql.hudi.HoodieSparkSessionExtension")
             .config("spark.sql.catalog.spark_catalog", "org.apache.spark.sql.hudi.catalog.HoodieCatalog")
             .config("spark.kryo.registrator", "org.apache.spark.HoodieSparkKryoRegistrar")
             .config("spark.sql.session.timeZone", "UTC")
             .config("spark.sql.shuffle.partitions", os.getenv("SHUFFLE_PARTITIONS", "8"))
             .getOrCreate())
    spark.sparkContext.setLogLevel("WARN")
    return spark


# ------------------------------------------------------------------ schema
EVENT_SCHEMA = T.StructType(
    [T.StructField("event_id", T.StringType()), T.StructField("event_ts", T.StringType())]
    + [T.StructField(f, T.StringType()) for f in STRING_FIELDS]
    + [T.StructField(f, T.LongType()) for f in INT_FIELDS]
    + [T.StructField(f, T.DoubleType()) for f in FLOAT_FIELDS]
    + [T.StructField("raw", T.MapType(T.StringType(), T.StringType()))]
)


def clean_events(df: DataFrame) -> DataFrame:
    """Type, clean and normalise canonical events (shared by streaming and training)."""
    for f in INT_FIELDS:
        df = df.withColumn(f, F.greatest(F.coalesce(F.col(f).cast("long"), F.lit(0)), F.lit(0)))
    for f in FLOAT_FIELDS:
        c = F.col(f).cast("double")
        c = F.when(F.isnan(c) | c.isNull() | (F.abs(c) == float("inf")), F.lit(0.0)).otherwise(c)
        df = df.withColumn(f, F.greatest(c, F.lit(0.0)))
    df = (df.withColumn("proto", F.lower(F.coalesce(F.trim("proto"), F.lit("-"))))
            .withColumn("service", F.lower(F.coalesce(F.trim("service"), F.lit("-"))))
            .withColumn("conn_state", F.upper(F.coalesce(F.trim("conn_state"), F.lit("-"))))
            .withColumn("device_id", F.coalesce("device_id", F.lit("unknown")))
            .withColumn("device_type", F.coalesce("device_type", F.lit("unknown")))
            .withColumn("true_class", F.when(F.col("true_class").isin(CLASSES), F.col("true_class"))))
    return df


def parse_kafka(kafka_df: DataFrame) -> DataFrame:
    """Kafka records -> clean, deduplicated Silver events (without predictions)."""
    parsed = (kafka_df
              .select(F.from_json(F.col("value").cast("string"), EVENT_SCHEMA).alias("e"),
                      F.col("partition").alias("kafka_partition"),
                      F.col("offset").alias("kafka_offset"))
              .select("e.*", "kafka_partition", "kafka_offset")
              .drop("raw")
              .withColumn("event_ts", F.to_timestamp("event_ts"))
              .where(F.col("event_id").isNotNull() & F.col("event_ts").isNotNull()))
    return (clean_events(parsed)
            .dropDuplicates(["event_id"])
            .withColumn("ingest_ts", F.current_timestamp())
            .withColumn("window_start", F.date_trunc("minute", "event_ts"))
            .withColumn("event_date", F.date_format("event_ts", "yyyy-MM-dd")))


def add_features(df: DataFrame) -> DataFrame:
    pkts = F.col("src_pkts") + F.col("dst_pkts")
    return (df.withColumn("total_bytes", F.col("src_bytes") + F.col("dst_bytes"))
              .withColumn("bytes_ratio", F.col("src_bytes") / (F.col("dst_bytes") + 1.0))
              .withColumn("bytes_per_pkt", (F.col("src_bytes") + F.col("dst_bytes")) / (pkts + 1.0))
              .withColumn("pkts_per_sec", pkts / (F.col("duration") + 0.001)))


def with_label(df: DataFrame) -> DataFrame:
    mapping = F.create_map(*[x for c, i in CLASS_INDEX.items() for x in (F.lit(c), F.lit(float(i)))])
    return df.withColumn("label", mapping[F.col("true_class")])


# ------------------------------------------------------------- the model
INDEXED = [f"{c}_idx" for c in CATEGORICAL_FEATURES]
FEATURE_COLUMNS = NUMERIC_FEATURES + DERIVED_FEATURES + INDEXED


def build_pipeline(num_trees: int = 80, max_depth: int = 12) -> Pipeline:
    indexer = StringIndexer(inputCols=CATEGORICAL_FEATURES, outputCols=INDEXED, handleInvalid="keep")
    assembler = VectorAssembler(inputCols=FEATURE_COLUMNS, outputCol="features", handleInvalid="keep")
    rf = RandomForestClassifier(featuresCol="features", labelCol="label", weightCol="weight",
                                numTrees=num_trees, maxDepth=max_depth, maxBins=64,
                                minInstancesPerNode=2, subsamplingRate=0.8,
                                featureSubsetStrategy="sqrt", seed=42)
    return Pipeline(stages=[indexer, assembler, rf])


def score(model: PipelineModel, version: str, df: DataFrame) -> DataFrame:
    labels = F.array(*[F.lit(c) for c in CLASSES])
    out = model.transform(add_features(df))
    return (out.withColumn("predicted_class", F.element_at(labels, F.col("prediction").cast("int") + 1))
               .withColumn("confidence", F.round(F.array_max(vector_to_array("probability")), 4))
               .withColumn("model_version", F.lit(version))
               .drop("features", "rawPrediction", "probability", "prediction", *INDEXED))


class ModelRegistry:
    """File-based registry: <MODELS_DIR>/<version>/ + a CURRENT pointer file.

    The streaming job calls get() every micro-batch; when Airflow promotes a new
    model the pointer changes and the new model is hot-loaded without a restart.
    """

    def __init__(self, root: str = MODELS_DIR):
        self.root = root
        self.version = None
        self.model = None

    def current_version(self):
        try:
            with open(os.path.join(self.root, "CURRENT")) as fh:
                return fh.read().strip() or None
        except FileNotFoundError:
            return None

    def get(self, wait: bool = True):
        v = self.current_version()
        while v is None and wait:
            log.warning("no promoted model yet in %s, waiting...", self.root)
            time.sleep(10)
            v = self.current_version()
        if v != self.version:
            self.model = PipelineModel.load(os.path.join(self.root, v))
            log.info("loaded model %s", v)
            self.version = v
        return self.model, self.version

    def promote(self, version: str):
        tmp = os.path.join(self.root, ".CURRENT.tmp")
        with open(tmp, "w") as fh:
            fh.write(version)
        os.replace(tmp, os.path.join(self.root, "CURRENT"))


# ------------------------------------------------------------------- Hudi
def hudi_write(df: DataFrame, path: str, table: str, key: str, precombine: str,
               partition: str, operation: str = "upsert"):
    opts = {
        "hoodie.table.name": table,
        "hoodie.datasource.write.table.name": table,
        "hoodie.datasource.write.table.type": "COPY_ON_WRITE",
        "hoodie.datasource.write.operation": operation,
        "hoodie.datasource.write.recordkey.field": key,
        "hoodie.datasource.write.precombine.field": precombine,
        "hoodie.datasource.write.partitionpath.field": partition,
        "hoodie.datasource.write.hive_style_partitioning": "true",
        "hoodie.upsert.shuffle.parallelism": "4",
        "hoodie.insert.shuffle.parallelism": "4",
        "hoodie.bulkinsert.shuffle.parallelism": "4",
        "hoodie.cleaner.commits.retained": "10",
        "hoodie.keep.min.commits": "20",
        "hoodie.keep.max.commits": "30",
        "hoodie.parquet.small.file.limit": str(64 * 1024 * 1024),
    }
    df.write.format("hudi").options(**opts).mode("append").save(path)


def table_exists(path: str) -> bool:
    return os.path.isdir(os.path.join(path, ".hoodie"))


# --------------------------------------------------------------- Postgres
def pg_params():
    return dict(host=os.getenv("PG_HOST", "postgres"), port=int(os.getenv("PG_PORT", "5432")),
                dbname=os.getenv("PG_DB", "iot"), user=os.getenv("PG_USER", "iot"),
                password=os.getenv("PG_PASSWORD", "iot"))


@contextmanager
def pg_conn():
    import psycopg2
    conn = psycopg2.connect(connect_timeout=10, **pg_params())
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def pg_upsert(conn, table, cols, rows, conflict, update=None, do_nothing=False):
    """INSERT ... ON CONFLICT (conflict) DO UPDATE / DO NOTHING (idempotent sink)."""
    from psycopg2.extras import execute_values
    if not rows:
        return 0
    if do_nothing:
        action = "DO NOTHING"
    else:
        update = update or [c for c in cols if c not in conflict]
        action = "DO UPDATE SET " + ", ".join(f"{c} = EXCLUDED.{c}" for c in update)
    sql = (f"INSERT INTO {table} ({', '.join(cols)}) VALUES %s "
           f"ON CONFLICT ({', '.join(conflict)}) {action}")
    with conn.cursor() as cur:
        execute_values(cur, sql, rows, page_size=1000)
    return len(rows)


def to_json(obj) -> str:
    return json.dumps(obj, default=str)
