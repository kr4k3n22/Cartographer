"""FastAPI application factory."""

from fastapi import FastAPI

from cartograph import __version__
from cartograph.api.health import router as health_router
from cartograph.api.security import SecurityHeadersMiddleware
from cartograph.core.settings import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    docs_enabled = settings.environment != "production"
    app = FastAPI(
        title="CARTOGRAPH API",
        version=__version__,
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs" if docs_enabled else None,
        redoc_url=None,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health_router, prefix="/api/v1")
    return app


app = create_app()
