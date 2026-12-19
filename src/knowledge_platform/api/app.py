"""FastAPI application factory."""

from fastapi import FastAPI


def create_app() -> FastAPI:
    app = FastAPI(title="Enterprise AI Knowledge Platform")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
