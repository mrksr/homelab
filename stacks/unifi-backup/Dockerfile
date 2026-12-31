FROM python:3-alpine

COPY --from=ghcr.io/astral-sh/uv:0.13.8 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

RUN apk add --no-cache git

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY unifi_backup.py .

RUN adduser -D -u 1000 app && mkdir /data && chown app /data
USER app
VOLUME /data
ENTRYPOINT ["/app/.venv/bin/python", "unifi_backup.py"]
