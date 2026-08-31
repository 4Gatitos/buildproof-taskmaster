FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BUILDPROOF_FIXTURE_ROOT=/app/fixtures \
    BUILDPROOF_STATE_ROOT=/tmp/buildproof \
    PORT=8080

WORKDIR /app

RUN addgroup --system buildproof \
    && adduser --system --ingroup buildproof --no-create-home buildproof

COPY pyproject.toml requirements.lock README.md LICENSE /app/
COPY src /app/src
COPY fixtures /app/fixtures

RUN python -m pip install --no-cache-dir -r requirements.lock \
    && python -m pip install --no-cache-dir --no-build-isolation --no-deps .

USER buildproof
EXPOSE 8080

CMD ["python", "-m", "uvicorn", "buildproof.web:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
