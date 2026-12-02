FROM apache/spark:3.5.3-scala2.12-java11-python3-ubuntu

USER root

ARG SPARK_VERSION=3.5.3
ARG HUDI_VERSION=0.15.0
ARG MAVEN=https://repo1.maven.org/maven2

# Extra jars: Hudi bundle, Kafka source, PostgreSQL JDBC.
RUN set -eux; cd /opt/spark/jars; \
    for url in \
      "$MAVEN/org/apache/hudi/hudi-spark3.5-bundle_2.12/$HUDI_VERSION/hudi-spark3.5-bundle_2.12-$HUDI_VERSION.jar" \
      "$MAVEN/org/apache/spark/spark-sql-kafka-0-10_2.12/$SPARK_VERSION/spark-sql-kafka-0-10_2.12-$SPARK_VERSION.jar" \
      "$MAVEN/org/apache/spark/spark-token-provider-kafka-0-10_2.12/$SPARK_VERSION/spark-token-provider-kafka-0-10_2.12-$SPARK_VERSION.jar" \
      "$MAVEN/org/apache/kafka/kafka-clients/3.4.1/kafka-clients-3.4.1.jar" \
      "$MAVEN/org/apache/commons/commons-pool2/2.11.1/commons-pool2-2.11.1.jar" \
      "$MAVEN/org/postgresql/postgresql/42.7.4/postgresql-42.7.4.jar" ; do \
      python3 -c "import sys,urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[1].rsplit('/',1)[1])" "$url"; \
    done; chmod 644 /opt/spark/jars/*.jar

RUN pip install --no-cache-dir numpy==1.24.4 pandas==2.0.3 pyarrow==14.0.2 psycopg2-binary==2.9.10

ENV PYTHONPATH=/opt/iot-ids/src:/opt/iot-ids/spark:/opt/iot-ids \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/spark/bin:$PATH \
    HOME=/tmp

COPY docker/spark/spark-defaults.conf /opt/spark/conf/spark-defaults.conf
COPY docker/spark/log4j2.properties /opt/spark/conf/log4j2.properties
COPY src /opt/iot-ids/src
COPY spark /opt/iot-ids/spark
COPY scripts /opt/iot-ids/scripts

WORKDIR /opt/iot-ids
