# syntax=docker/dockerfile:1
FROM node:24-bookworm-slim AS frontend
WORKDIR /build
RUN --mount=type=bind,source=.,target=/context \
    set -eu; \
    mkdir -p /out/ui; \
    if [ -f /context/ui/package.json ]; then \
        cp -R /context/ui /build/ui; \
        cd /build/ui; \
        npm ci; \
        npm run build; \
        cp -R dist /out/ui/dist; \
    fi

FROM python:3.12-slim AS dependencies
WORKDIR /app
COPY pyproject.toml .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -c "import subprocess, sys, tomllib; subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', *tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies']])"

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=dependencies /opt/venv /opt/venv
COPY --from=frontend /out/ ./
COPY packages/ packages/
COPY --chown=0:0 policies/default_policies.cedar policies/schema.cedarschema policies/
RUN chmod 0555 /app/policies && chmod 0444 /app/policies/default_policies.cedar /app/policies/schema.cedarschema
USER 65534:65534
EXPOSE 8000
CMD ["sh", "-c", "exec python -m uvicorn packages.mcp_proxy.app:create_app --factory --host 0.0.0.0 --port \"${PORT:-8000}\" --workers 1"]
