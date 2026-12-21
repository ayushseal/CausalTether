FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml .
RUN python -c "import subprocess,sys,tomllib; subprocess.check_call([sys.executable,'-m','pip','install','--no-cache-dir',*tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']])"
COPY packages/ packages/
COPY policies/ policies/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
CMD ["python","-m","uvicorn","packages.mcp_proxy.app:create_app","--factory","--host","0.0.0.0","--port","8000"]
