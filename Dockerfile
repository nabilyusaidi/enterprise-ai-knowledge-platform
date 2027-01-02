# The platform's image. The API is the default command; other processes use the same image.
# Guide: docs/setup/image.md

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS build
COPY --from=uv /uv /usr/local/bin/uv
# Use the Python of this image, and copy files because the cache is on another file system.
ENV UV_PYTHON_DOWNLOADS=never UV_PYTHON=/usr/local/bin/python3 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock ./
# Installed before the code, so a code change does not download the packages again.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project
COPY src ./src
# Offline and without the cache: the build must fail when uv would download a build tool.
RUN uv sync --locked --no-dev --no-editable --offline

FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin platform
# Owned by root, so the running process cannot change its own code.
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=1s --retries=3 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health', timeout=3)"]
# All interfaces of the container. Which addresses of the host can reach it is set when it starts.
# --no-proxy-headers: uvicorn would trust a forwarded address from this machine by itself. The
# platform has its own setting for that, API_TRUSTED_PROXIES.
CMD ["uvicorn", "--factory", "knowledge_platform.api.app:create_app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-proxy-headers"]
