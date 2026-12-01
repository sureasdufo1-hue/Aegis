FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Dashboard code only. Rules, playbooks, and approved captures are supplied by
# explicit read-only mounts; logs, keys, VM data, and evidence are not image data.
COPY analyzer ./analyzer
COPY dashboard ./dashboard

RUN groupadd --gid 10001 soc \
    && useradd --uid 10001 --gid 10001 --no-create-home soc \
    && mkdir -p /app/logs /app/runtime \
    && chown -R soc:soc /app/logs /app/runtime

USER soc

EXPOSE 8501

CMD ["python", "-m", "uvicorn", "dashboard.app:app", "--host", "0.0.0.0", "--port", "8501"]
