"""FastAPI application factory."""

from fastapi import FastAPI

from cartographer import __version__
from cartographer.api import (
    routes_ai,
    routes_attack,
    routes_auth,
    routes_automap,
    routes_baselines,
    routes_blast,
    routes_detections,
    routes_devices,
    routes_discovery,
    routes_evidence,
    routes_findings,
    routes_graph,
    routes_hunting,
    routes_hunts,
    routes_identity,
    routes_imports,
    routes_ingest,
    routes_inventory,
    routes_live,
    routes_mapai,
    routes_maps,
    routes_notes,
    routes_overlays,
    routes_overview,
    routes_reference,
    routes_reports,
    routes_resolution,
    routes_roles,
    routes_search_csv,
    routes_sigma,
    routes_traffic,
    routes_users,
    routes_vulns,
    routes_workspaces,
)
from cartographer.api.health import router as health_router
from cartographer.api.security import CorrelationIdMiddleware, SecurityHeadersMiddleware
from cartographer.core.settings import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    docs_enabled = settings.environment != "production"
    app = FastAPI(
        title="Cartographer API",
        version=__version__,
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs" if docs_enabled else None,
        redoc_url=None,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CorrelationIdMiddleware)
    app.include_router(health_router, prefix="/api/v1")
    for module in (
        routes_auth,
        routes_users,
        routes_workspaces,
        routes_inventory,
        routes_automap,
        routes_maps,
        routes_search_csv,
        routes_evidence,
        routes_imports,
        routes_ingest,
        routes_traffic,
        routes_live,
        routes_resolution,
        routes_notes,
        routes_baselines,
        routes_reference,
        routes_detections,
        routes_roles,
        routes_devices,
        routes_vulns,
        routes_hunting,
        routes_hunts,
        routes_discovery,
        routes_findings,
        routes_graph,
        routes_attack,
        routes_overview,
        routes_blast,
        routes_sigma,
        routes_identity,
        routes_reports,
        routes_ai,
        routes_mapai,
        routes_overlays,
    ):
        app.include_router(module.router, prefix="/api/v1")
    return app


app = create_app()
