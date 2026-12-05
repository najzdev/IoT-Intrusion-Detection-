"""Tests for the shared Spark logic in spark/common.py.

These run on a local SparkSession (no Kafka, Hudi or PostgreSQL needed) and
are skipped automatically when pyspark is not installed. Requires Java 8/11/17.

    pip install -r requirements-dev.txt
    python3 -m pytest tests/test_spark_common.py -q
"""

import json
import math
import os
import sys
import types
from datetime import datetime

import pytest

pytest.importorskip("pyspark")

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "spark"))

import common  # noqa: E402
from iot_ids.schema import CLASSES, FLOAT_FIELDS, INT_FIELDS, STRING_FIELDS  # noqa: E402
from pyspark.sql import functions as F  # noqa: E402


@pytest.fixture(scope="module")
def spark():
    # Deliberately not common.get_spark(): that one needs the Hudi jars.
    from pyspark.sql import SparkSession
    session = (SparkSession.builder.master("local[1]").appName("iot-ids-tests")
               .config("spark.sql.session.timeZone", "UTC")
               .config("spark.sql.shuffle.partitions", "1")
               .config("spark.ui.enabled", "false")
               .getOrCreate())
    session.sparkContext.setLogLevel("ERROR")
    yield session
    session.stop()


def make_events(spark, rows):
    """Build a DataFrame with common.EVENT_SCHEMA from partial dicts."""
    names = common.EVENT_SCHEMA.fieldNames()
    return spark.createDataFrame([tuple(r.get(n) for n in names) for r in rows], common.EVENT_SCHEMA)


def event(**kw):
    base = {"event_id": "e1", "event_ts": "2026-12-05T10:15:42.123+00:00", "dataset": "ton_iot",
            "src_ip": "10.0.0.5", "dst_ip": "192.168.1.20", "device_id": "thermostat-20",
            "device_type": "thermostat", "proto": "tcp", "service": "http", "conn_state": "SF",
            "true_class": "Normal"}
    base.update({f: 0 for f in INT_FIELDS})
    base.update({f: 0.0 for f in FLOAT_FIELDS})
    base.update(kw)
    return base


# ------------------------------------------------------------ clean_events
def test_clean_events_clamps_bad_numbers(spark):
    df = make_events(spark, [event(src_port=-5, dst_port=None, duration=float("nan"),
                                   src_bytes=float("inf"), dst_bytes=-3.0, src_pkts=None,
                                   dst_pkts=7.5)])
    r = common.clean_events(df).first()
    assert r["src_port"] == 0 and r["dst_port"] == 0
    assert r["duration"] == 0.0 and r["src_bytes"] == 0.0 and r["dst_bytes"] == 0.0
    assert r["src_pkts"] == 0.0 and r["dst_pkts"] == 7.5


def test_clean_events_handles_negative_infinity(spark):
    r = common.clean_events(make_events(spark, [event(duration=float("-inf"))])).first()
    assert r["duration"] == 0.0


def test_clean_events_normalises_categories(spark):
    df = make_events(spark, [event(proto=" TCP ", service=" HTTP", conn_state="sf ",
                                   device_id=None, device_type=None)])
    r = common.clean_events(df).first()
    assert (r["proto"], r["service"], r["conn_state"]) == ("tcp", "http", "SF")
    assert (r["device_id"], r["device_type"]) == ("unknown", "unknown")


def test_clean_events_missing_categories_become_dash(spark):
    r = common.clean_events(make_events(spark, [event(proto=None, service=None, conn_state=None)])).first()
    assert (r["proto"], r["service"], r["conn_state"]) == ("-", "-", "-")


def test_clean_events_drops_unknown_labels(spark):
    df = make_events(spark, [event(event_id="a", true_class="DDoS"),
                             event(event_id="b", true_class="bogus"),
                             event(event_id="c", true_class=None)])
    got = {r["event_id"]: r["true_class"] for r in common.clean_events(df).collect()}
    assert got == {"a": "DDoS", "b": None, "c": None}


def test_clean_events_keeps_types(spark):
    out = common.clean_events(make_events(spark, [event()]))
    types_ = dict(out.dtypes)
    assert all(types_[f] == "bigint" for f in INT_FIELDS)
    assert all(types_[f] == "double" for f in FLOAT_FIELDS)
    assert all(types_[f] == "string" for f in STRING_FIELDS)


# ------------------------------------------------------------ add_features
def test_add_features_values(spark):
    df = make_events(spark, [event(src_bytes=100.0, dst_bytes=50.0, src_pkts=3.0, dst_pkts=1.0,
                                   duration=1.999)])
    r = common.add_features(df).first()
    assert r["total_bytes"] == 150.0
    assert r["bytes_ratio"] == pytest.approx(100 / 51)
    assert r["bytes_per_pkt"] == pytest.approx(30.0)
    assert r["pkts_per_sec"] == pytest.approx(2.0)


def test_add_features_never_divides_by_zero(spark):
    r = common.add_features(common.clean_events(make_events(spark, [event()]))).first()
    for f in ("total_bytes", "bytes_ratio", "bytes_per_pkt", "pkts_per_sec"):
        assert r[f] == 0.0 and not math.isnan(r[f])


# -------------------------------------------------------------- with_label
def test_with_label_maps_classes_to_indices(spark):
    rows = [event(event_id=c, true_class=c) for c in CLASSES] + [event(event_id="x", true_class=None)]
    got = {r["event_id"]: r["label"] for r in common.with_label(make_events(spark, rows)).collect()}
    assert got == {"Normal": 0.0, "DDoS": 1.0, "Scan": 2.0, "Intrusion": 3.0, "x": None}


# ------------------------------------------------------------- parse_kafka
def _kafka_df(spark, messages):
    rows = [(m if isinstance(m, str) else json.dumps(m), 0, off) for off, m in enumerate(messages)]
    return (spark.createDataFrame(rows, "v string, partition int, offset long")
            .withColumn("value", F.col("v").cast("binary")).drop("v"))


def test_parse_kafka_parses_dedupes_and_filters(spark):
    good = dict(event(event_id="dup", proto="UDP"), raw={"orig": "row"})
    messages = [
        good,
        dict(good),                                  # duplicate event_id
        event(event_id="other", true_class="Scan"),
        event(event_id=None),                        # no id -> dropped
        event(event_id="no-ts", event_ts=None),      # no timestamp -> dropped
        event(event_id="bad-ts", event_ts="yesterday"),
        "{not json",                                 # malformed -> dropped
    ]
    out = common.parse_kafka(_kafka_df(spark, messages))
    # Format timestamps in Spark (UTC session) so the test does not depend on the local timezone.
    fmt = "yyyy-MM-dd HH:mm:ss.SSS"
    rows = {r["event_id"]: r for r in out.withColumn("ts_str", F.date_format("event_ts", fmt))
                                         .withColumn("ws_str", F.date_format("window_start", fmt))
                                         .collect()}

    assert set(rows) == {"dup", "other"}
    assert "raw" not in out.columns
    for col in ("kafka_partition", "kafka_offset", "ingest_ts", "window_start", "event_date"):
        assert col in out.columns
    r = rows["dup"]
    assert r["proto"] == "udp"  # cleaned by clean_events
    assert r["ts_str"] == "2026-12-05 10:15:42.123"
    assert r["ws_str"] == "2026-12-05 10:15:00.000"
    assert r["event_date"] == "2026-12-05"


# ---------------------------------------------- pipeline + scoring + registry
def _training_rows():
    """Small, cleanly separable dataset: one traffic pattern per class."""
    patterns = {
        "Normal":    dict(proto="tcp", service="http", conn_state="SF", src_bytes=500.0, dst_bytes=4000.0,
                          src_pkts=6.0, dst_pkts=8.0, duration=1.5, dst_port=80),
        "DDoS":      dict(proto="udp", service="-", conn_state="S0", src_bytes=60000.0, dst_bytes=0.0,
                          src_pkts=900.0, dst_pkts=0.0, duration=0.01, dst_port=53),
        "Scan":      dict(proto="tcp", service="-", conn_state="REJ", src_bytes=0.0, dst_bytes=0.0,
                          src_pkts=1.0, dst_pkts=1.0, duration=0.0, dst_port=3389),
        "Intrusion": dict(proto="tcp", service="ssh", conn_state="SF", src_bytes=3000.0, dst_bytes=300.0,
                          src_pkts=40.0, dst_pkts=30.0, duration=20.0, dst_port=22),
    }
    rows = []
    for cls, p in patterns.items():
        for i in range(40):
            jitter = 1 + (i % 5) / 50
            r = dict(p, src_bytes=p["src_bytes"] * jitter, src_pkts=p["src_pkts"] * jitter)
            rows.append(event(event_id=f"{cls}-{i}", true_class=cls, **r))
    return rows


@pytest.fixture(scope="module")
def trained(spark):
    df = common.clean_events(make_events(spark, _training_rows()))
    train = common.with_label(common.add_features(df)).withColumn("weight", F.lit(1.0))
    model = common.build_pipeline(num_trees=10, max_depth=5).fit(train)
    return model, df


def test_build_pipeline_stages():
    stages = common.build_pipeline(num_trees=7, max_depth=3).getStages()
    assert [type(s).__name__ for s in stages] == ["StringIndexer", "VectorAssembler", "RandomForestClassifier"]
    rf = stages[-1]
    assert rf.getNumTrees() == 7 and rf.getMaxDepth() == 3 and rf.getWeightCol() == "weight"


def test_feature_columns_are_consistent():
    assert len(common.FEATURE_COLUMNS) == len(set(common.FEATURE_COLUMNS))
    assert all(c.endswith("_idx") for c in common.INDEXED)


def test_score_outputs_predictions(trained):
    model, df = trained
    scored = common.score(model, "rf-test", df)
    for dropped in ("features", "rawPrediction", "probability", "prediction", *common.INDEXED):
        assert dropped not in scored.columns
    rows = scored.select("true_class", "predicted_class", "confidence", "model_version").collect()
    assert {r["model_version"] for r in rows} == {"rf-test"}
    assert all(r["predicted_class"] in CLASSES for r in rows)
    assert all(0.0 <= r["confidence"] <= 1.0 for r in rows)
    accuracy = sum(r["true_class"] == r["predicted_class"] for r in rows) / len(rows)
    assert accuracy >= 0.95


def test_score_handles_unseen_categories(trained, spark):
    model, _ = trained
    unseen = common.clean_events(make_events(spark, [event(proto="sctp", service="gopher", conn_state="OTH")]))
    r = common.score(model, "rf-test", unseen).first()
    assert r["predicted_class"] in CLASSES


def test_evaluate_with_a_class_missing_from_the_test_set(trained):
    # Regression test: Spark's precisionByLabel used to raise "key not found"
    # when a class (here Scan and Intrusion) had no row in the test set.
    import train_model
    model, df = trained
    test = common.with_label(common.add_features(df.where(F.col("true_class").isin("Normal", "DDoS"))))
    metrics, per_class, confusion = train_model.evaluate(model, test)
    assert metrics["accuracy"] >= 0.95
    assert per_class["Scan"] == per_class["Intrusion"] == {"precision": None, "recall": None, "f1": None}
    assert per_class["Normal"]["f1"] is not None and per_class["DDoS"]["f1"] is not None
    assert {c["true"] for c in confusion} == {"Normal", "DDoS"}


def test_model_registry_promote_and_hot_reload(trained, tmp_path):
    model, _ = trained
    registry = common.ModelRegistry(root=str(tmp_path))
    assert registry.current_version() is None
    assert registry.get(wait=False) == (None, None)

    model.write().overwrite().save(str(tmp_path / "rf-v1"))
    registry.promote("rf-v1")
    assert (tmp_path / "CURRENT").read_text() == "rf-v1"
    assert not (tmp_path / ".CURRENT.tmp").exists()

    loaded, version = registry.get(wait=False)
    assert version == "rf-v1" and loaded is not None
    assert registry.get(wait=False)[0] is loaded  # unchanged pointer -> no reload

    model.write().overwrite().save(str(tmp_path / "rf-v2"))
    registry.promote("rf-v2")
    reloaded, version = registry.get(wait=False)
    assert version == "rf-v2" and reloaded is not loaded


def test_model_registry_empty_pointer(tmp_path):
    (tmp_path / "CURRENT").write_text("  \n")
    assert common.ModelRegistry(root=str(tmp_path)).current_version() is None


# ------------------------------------------------------- small helpers
def test_table_exists(tmp_path):
    assert not common.table_exists(str(tmp_path))
    (tmp_path / ".hoodie").mkdir()
    assert common.table_exists(str(tmp_path))


def test_to_json_serialises_datetimes():
    assert json.loads(common.to_json({"t": datetime(2026, 1, 2, 3, 4)})) == {"t": "2026-01-02 03:04:00"}


def test_pg_params_from_env(monkeypatch):
    monkeypatch.setenv("PG_HOST", "db")
    monkeypatch.setenv("PG_PORT", "6543")
    p = common.pg_params()
    assert p["host"] == "db" and p["port"] == 6543


@pytest.fixture
def fake_execute_values(monkeypatch):
    calls = []
    extras = types.ModuleType("psycopg2.extras")
    extras.execute_values = lambda cur, sql, rows, page_size: calls.append((sql, rows))
    pkg = types.ModuleType("psycopg2")
    pkg.extras = extras
    monkeypatch.setitem(sys.modules, "psycopg2", pkg)
    monkeypatch.setitem(sys.modules, "psycopg2.extras", extras)
    return calls


class _Conn:
    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_pg_upsert_do_update(fake_execute_values):
    n = common.pg_upsert(_Conn(), "t", ["k", "a", "b"], [(1, 2, 3)], ["k"])
    sql, rows = fake_execute_values[0]
    assert n == 1 and rows == [(1, 2, 3)]
    assert sql == ("INSERT INTO t (k, a, b) VALUES %s ON CONFLICT (k) "
                   "DO UPDATE SET a = EXCLUDED.a, b = EXCLUDED.b")


def test_pg_upsert_do_nothing_and_explicit_update(fake_execute_values):
    common.pg_upsert(_Conn(), "t", ["k", "a"], [(1, 2)], ["k"], do_nothing=True)
    common.pg_upsert(_Conn(), "t", ["k", "a", "b"], [(1, 2, 3)], ["k"], update=["b"])
    assert fake_execute_values[0][0].endswith("ON CONFLICT (k) DO NOTHING")
    assert fake_execute_values[1][0].endswith("DO UPDATE SET b = EXCLUDED.b")


def test_pg_upsert_no_rows_is_a_noop(fake_execute_values):
    assert common.pg_upsert(_Conn(), "t", ["k"], [], ["k"]) == 0
    assert fake_execute_values == []
