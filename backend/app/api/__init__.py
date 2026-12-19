from fastapi import APIRouter

from app.api import agents, alerts, dashboard, demo, events, health, investigations, reports, response, settings

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(events.router)
api_router.include_router(alerts.router)
api_router.include_router(dashboard.router)
api_router.include_router(agents.router)
api_router.include_router(investigations.router)
api_router.include_router(reports.router)
api_router.include_router(response.router)
api_router.include_router(settings.router)
api_router.include_router(demo.router)
