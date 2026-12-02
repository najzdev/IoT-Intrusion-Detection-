#!/usr/bin/env bash
# One-shot init: make sure a dataset exists, then train + promote the first model.
set -euo pipefail

MODELS="${LAKEHOUSE:-/lakehouse}/models/random_forest"
DATASET_PATH="${DATASET_PATH:-/data/sample/ton_iot_sample.csv}"

if [[ -f "$MODELS/CURRENT" ]]; then
  echo "model $(cat "$MODELS/CURRENT") already promoted - nothing to do"
  exit 0
fi

if ! compgen -G "$DATASET_PATH" >/dev/null && [[ ! -d "$DATASET_PATH" ]]; then
  echo "dataset $DATASET_PATH not found -> generating the synthetic TON_IoT-format sample"
  python3 -m iot_ids.synthetic --out /data/sample/ton_iot_sample.csv --rows 120000
  DATASET_PATH=/data/sample/ton_iot_sample.csv
fi

mkdir -p "$MODELS" /lakehouse/bootstrap
python3 -m iot_ids.convert --file "$DATASET_PATH" --dataset "${DATASET:-auto}" \
  --out /lakehouse/bootstrap/bootstrap.jsonl --limit 300000

spark-submit --master 'local[*]' --driver-memory "${SPARK_DRIVER_MEMORY:-2g}" \
  /opt/iot-ids/spark/train_model.py --source jsonl --input /lakehouse/bootstrap/bootstrap.jsonl \
  --promote always
