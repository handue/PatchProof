# PatchProof: one image that serves the API and the built web UI.
#
#   docker build -t patchproof .
#   docker run --rm -p 8000:8000 --env-file .env patchproof
#
# Stage 1 builds the React app; stage 2 installs the Python package and copies
# the static bundle next to it. Stored runs under eval/results/ are baked into
# the image, so a deployment without an API key still shows real evidence.

FROM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim AS app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATCHPROOF_DB=/data/patchproof.sqlite \
    PORT=8000
WORKDIR /app

COPY pyproject.toml README.md ./
COPY patchproof/ patchproof/
RUN pip install .

COPY examples/ examples/
COPY eval/results/ eval/results/
COPY --from=web /web/dist/ web/dist/

# The SQLite index is rebuilt from eval/results/ on start, so /data does not
# need to persist. New live runs are written under eval/results/ in the container.
RUN useradd --create-home --uid 10001 patchproof \
    && mkdir -p /data \
    && chown -R patchproof:patchproof /data /app/eval
USER patchproof

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health')" || exit 1

# One worker on purpose: the run manager keeps live-run state in process.
CMD ["sh", "-c", "exec uvicorn patchproof.api.app:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
