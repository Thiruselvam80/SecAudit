FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SECAUDIT_CONTAINER=1
LABEL org.opencontainers.image.source="https://github.com/Thiruselvam80/SecAudit"
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 audituser && mkdir /data && chown audituser /data
COPY secaudit/ ./secaudit/
COPY examples/ ./examples/
COPY approved.json .
USER audituser
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=4 CMD ["python", "-c", "import urllib.request as u,os; u.urlopen(u.Request('http://127.0.0.1:8765/api/overview',headers={'Authorization':'Bearer '+os.environ['SECAUDIT_TOKEN']}),timeout=4).close()"]
ENTRYPOINT ["python", "-m", "secaudit", "serve", "--state", "/data"]
