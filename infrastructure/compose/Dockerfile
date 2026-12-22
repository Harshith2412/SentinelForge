# STATUS: deployable-not-run (no container runtime in build environment).
FROM docker.io/library/python:3.12-slim
RUN useradd --create-home --uid 10001 sf
WORKDIR /app
COPY backend/requirements.lock backend/requirements.lock
RUN pip install --no-cache-dir -r backend/requirements.lock
COPY backend backend
COPY security security
COPY integrations integrations
COPY lab lab
ENV PYTHONPATH=/app/backend
RUN mkdir -p var && chown sf:sf var
USER sf
EXPOSE 8080
CMD ["python", "-m", "uvicorn", "sentinelforge.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
