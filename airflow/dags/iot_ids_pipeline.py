"""IoT IDS operations DAG - automated security reports and model retraining.

Every hour:
  security_reporting : Spark SQL statistics over the Hudi lakehouse -> HTML/JSON
                       report + summary tables in PostgreSQL, then alert retention.
  model_retraining   : decide whether to retrain (drift / age / new data), retrain
                       the Random Forest on Silver, champion/challenger promotion.
                       The streaming job hot-reloads the promoted model.

Batch Spark jobs run in sibling containers of the `iot-ids-spark` image through
the DockerOperator, sharing the lakehouse volume with the streaming job.
Trigger a forced retrain with:  {"force_retrain": true}
"""

import json
import os
from datetime import datetime, timedelta

from airflow import DAG
from airflow.models.param import Param
from airflow.operators.empty import EmptyOperator
from airflow.operators.python import PythonOperator, ShortCircuitOperator
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.providers.docker.operators.docker import DockerOperator
from airflow.providers.postgres.hooks.postgres import PostgresHook
from airflow.utils.task_group import TaskGroup
from docker.types import Mount

PG_CONN_ID = "iot_pg"
SPARK_IMAGE = os.getenv("IOT_SPARK_IMAGE", "iot-ids-spark:latest")

# Retraining policy
ACCURACY_THRESHOLD = 0.90   # live accuracy (last hour) below this => drift => retrain
MAX_MODEL_AGE_HOURS = 24    # retrain at least once a day ...
MIN_NEW_EVENTS = 5_000      # ... but only if enough new labelled traffic arrived


def spark_job(task_id: str, script: str, args: str, memory: str = "2g") -> DockerOperator:
    return DockerOperator(
        task_id=task_id,
        image=SPARK_IMAGE,
        docker_url=os.getenv("IOT_DOCKER_URL", "tcp://docker-proxy:2375"),
        network_mode=os.getenv("IOT_DOCKER_NETWORK", "rtids-net"),
        command=f"spark-submit --master local[*] --driver-memory {memory} /opt/iot-ids/spark/{script} {args}",
        mounts=[Mount(source=os.getenv("IOT_LAKEHOUSE_VOLUME", "rtids_lakehouse"),
                      target="/lakehouse", type="volume")],
        environment={k: os.environ[k] for k in ("PG_HOST", "PG_PORT", "PG_DB", "PG_USER", "PG_PASSWORD",
                                                 "LAKEHOUSE", "TZ") if k in os.environ},
        mount_tmp_dir=False,
        auto_remove="success",
        do_xcom_push=True,       # last log line = RESULT_JSON {...}
        retrieve_output=False,
        force_pull=False,
    )


def should_retrain(**ctx) -> bool:
    """Retrain on demand, on drift, or when the model is old and new data arrived."""
    if ctx["params"].get("force_retrain"):
        print("forced by dag_run.conf")
        return True
    hook = PostgresHook(postgres_conn_id=PG_CONN_ID)
    current = hook.get_first("SELECT version, trained_at FROM model_registry WHERE is_current "
                             "ORDER BY trained_at DESC LIMIT 1")
    if not current:
        print("no current model registered -> retrain")
        return True
    version, trained_at = current
    acc, events = hook.get_first(
        "SELECT SUM(correct_count)::float / NULLIF(SUM(event_count), 0), COALESCE(SUM(event_count), 0) "
        "FROM gold_attacks_by_type WHERE window_start > now() - interval '1 hour'")
    new_events = hook.get_first(
        "SELECT COALESCE(SUM(event_count), 0) FROM gold_attacks_by_type WHERE window_start > %s",
        parameters=(trained_at,))[0]
    age_h = (datetime.now(trained_at.tzinfo) - trained_at).total_seconds() / 3600
    print(f"model={version} age={age_h:.1f}h live_acc(1h)={acc} events(1h)={events} new_events={new_events}")

    if new_events < MIN_NEW_EVENTS:
        print("not enough new traffic since last training -> skip")
        return False
    if acc is not None and events >= 1000 and acc < ACCURACY_THRESHOLD:
        print(f"DRIFT: live accuracy {acc:.3f} < {ACCURACY_THRESHOLD} -> retrain")
        return True
    if age_h >= MAX_MODEL_AGE_HOURS:
        print("model older than max age -> retrain")
        return True
    return False


def summarize_training(**ctx):
    raw = ctx["ti"].xcom_pull(task_ids="model_retraining.retrain_random_forest")
    line = next((l for l in str(raw).splitlines()[::-1] if l.startswith("RESULT_JSON")), None)
    if not line:
        raise ValueError(f"training job returned no result: {raw!r}")
    result = json.loads(line[len("RESULT_JSON "):])
    verdict = "PROMOTED" if result["promoted"] else "REJECTED (champion kept)"
    print(f"{result['version']}: {verdict} - candidate f1={result['metrics']['f1']} "
          f"champion={result['champion']} f1={result['champion_f1']}")
    return result


with DAG(
    dag_id="iot_ids_pipeline",
    description="IoT IDS: hourly Spark SQL security report + automated Random Forest retraining",
    start_date=datetime(2026, 1, 1),
    schedule="@hourly",
    catchup=False,
    max_active_runs=1,
    default_args={"owner": "soc", "retries": 1, "retry_delay": timedelta(minutes=2)},
    params={"force_retrain": Param(False, type="boolean")},
    tags=["iot", "security", "spark", "hudi", "mlops"],
    doc_md=__doc__,
) as dag:
    start = EmptyOperator(task_id="start")
    end = EmptyOperator(task_id="end", trigger_rule="none_failed_min_one_success")

    with TaskGroup("security_reporting") as reporting:
        report = spark_job("spark_sql_security_report", "reports.py", "--hours 1")
        retention = SQLExecuteQueryOperator(
            task_id="apply_retention",
            conn_id=PG_CONN_ID,
            sql=[
                "DELETE FROM security_alerts WHERE event_ts < now() - interval '2 days'",
                "DELETE FROM pipeline_metrics WHERE processed_at < now() - interval '2 days'",
            ],
        )
        report >> retention

    with TaskGroup("model_retraining") as retraining:
        gate = ShortCircuitOperator(task_id="should_retrain", python_callable=should_retrain,
                                    ignore_downstream_trigger_rules=False)  # don't skip `end`
        train = spark_job("retrain_random_forest", "train_model.py",
                          "--source silver --since-hours 48 --promote if-better", memory="3g")
        summary = PythonOperator(task_id="summarize", python_callable=summarize_training)
        gate >> train >> summary

    start >> [reporting, retraining] >> end
