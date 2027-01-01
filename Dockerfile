# Builds an image with the server (myauth-server) and the command line tool (myauth).
FROM python:3.14-slim-trixie AS build
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first. They rarely change, so most builds reuse this step.
COPY pyproject.toml uv.lock ./
COPY packages/cli/pyproject.toml packages/cli/
COPY packages/config/pyproject.toml packages/config/
COPY packages/db/pyproject.toml packages/db/
COPY packages/sdk-python/pyproject.toml packages/sdk-python/
COPY packages/server/pyproject.toml packages/server/
RUN uv sync --locked --no-dev --no-install-workspace
COPY packages packages
RUN uv sync --locked --no-dev --no-editable

# The final image has no uv and no source tree, only what the server needs to run.
FROM python:3.14-slim-trixie
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
WORKDIR /work
USER 1000
EXPOSE 8000
CMD ["myauth-server", "run-hosted", "--host", "0.0.0.0"]
