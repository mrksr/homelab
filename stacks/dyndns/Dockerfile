FROM python:3-alpine

COPY --from=ghcr.io/astral-sh/uv:0.13.8 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY dyndns.py .

RUN adduser -D -u 1000 app
USER app
ENTRYPOINT ["/app/.venv/bin/python", "dyndns.py"]
