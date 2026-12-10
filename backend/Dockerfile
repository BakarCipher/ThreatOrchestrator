FROM python:3.14-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.lock.txt ./
RUN pip install --no-cache-dir -r requirements.lock.txt && useradd --create-home soar && mkdir -p /data/evidence && chown -R soar:soar /data
COPY orchestrator ./orchestrator
USER soar
EXPOSE 8017
CMD ["uvicorn", "orchestrator.main:app", "--host", "0.0.0.0", "--port", "8017"]
