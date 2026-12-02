.PHONY: help build up down clean logs ps test sample dashboard retrain report reports-copy query

help:
	@echo "make build     build the Spark and producer images"
	@echo "make up        start the full stack"
	@echo "make ps|logs   status / follow streaming + producer logs"
	@echo "make retrain   trigger the Airflow DAG with a forced retraining"
	@echo "make report    trigger the Airflow DAG (hourly report) now"
	@echo "make reports-copy  copy generated HTML reports to ./reports"
	@echo "make query     row counts of the Hudi Bronze/Silver/Gold tables (Spark SQL)"
	@echo "make test      unit tests"
	@echo "make down      stop | make clean  stop and delete all data"

build:
	docker compose build

up: build
	docker compose up -d
	@echo "Grafana  http://localhost:3000  (admin/admin)"
	@echo "Airflow  http://localhost:8080  (admin/admin)"
	@echo "Spark UI http://localhost:4040"

down:
	docker compose down

clean:
	docker compose down -v

ps:
	docker compose ps

logs:
	docker compose logs -f --tail 50 spark-streaming producer

test:
	python3 -m pytest tests -q

sample:
	PYTHONPATH=src python3 -m iot_ids.synthetic --out data/sample/ton_iot_sample.csv --rows 120000

dashboard:
	python3 scripts/build_dashboard.py

retrain:
	docker compose exec airflow airflow dags trigger iot_ids_pipeline -c '{"force_retrain": true}'

report:
	docker compose exec airflow airflow dags trigger iot_ids_pipeline

reports-copy:
	mkdir -p reports && docker compose cp spark-streaming:/lakehouse/reports/. reports/ && ls reports

query:
	docker compose run --rm --no-deps model-bootstrap spark-submit /opt/iot-ids/scripts/lakehouse_summary.py
