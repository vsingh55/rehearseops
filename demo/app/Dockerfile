FROM postgres:16-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY app.py /app/app.py
COPY entrypoint.sh /app/entrypoint.sh
COPY init.sql /app/init.sql
COPY migrate_v2_good.sql /app/migrate_v2_good.sql
COPY migrate_v2_bad.sql /app/migrate_v2_bad.sql

RUN chmod +x /app/entrypoint.sh \
    && printf 'rehearseops-demo-marker-v1\n' > /etc/rehearseops-marker

EXPOSE 8000 5432
ENTRYPOINT ["/app/entrypoint.sh"]
