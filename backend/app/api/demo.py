from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.deps import get_pipeline, require_api_key
from app.config import Settings, get_settings
from app.ingestion.collector import PayloadTooLarge
from app.ingestion.pipeline import IngestPipeline
from app.services import demo

router = APIRouter(prefix="/demo", tags=["demo"])


class ReplayRequest(BaseModel):
    datasets: list[str] | None = Field(default=None, max_length=50)
    reset: bool = False
    rebase: bool = True


@router.get("/datasets")
def datasets(settings: Settings = Depends(get_settings)) -> dict:
    return {"datasets": demo.available_datasets(settings.sample_data_dir), "simulated": True}


@router.post("/replay", status_code=202, dependencies=[Depends(require_api_key)])
def replay(
    body: ReplayRequest = Body(default_factory=ReplayRequest),
    pipeline: IngestPipeline = Depends(get_pipeline),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Replay the simulated sample datasets through the full pipeline. Idempotent."""
    if body.reset and settings.is_production:
        raise HTTPException(403, "reset is disabled when ENV=production")
    if not demo.available_datasets(settings.sample_data_dir):
        raise HTTPException(404, "no sample datasets are available")
    # Validate the whole request before the reset, so a bad request never leaves an empty database.
    try:
        selected = demo.select_datasets(settings.sample_data_dir, body.datasets)
    except demo.UnknownDataset as exc:
        raise HTTPException(422, str(exc)) from None
    if body.reset:
        demo.reset_database(pipeline.db)
    try:
        return demo.replay(
            pipeline.db,
            pipeline,
            settings.sample_data_dir,
            selected,
            rebase=body.rebase,
            max_events=settings.max_batch_events,
        )
    except demo.UnknownDataset as exc:
        raise HTTPException(422, str(exc)) from None
    except PayloadTooLarge as exc:
        raise HTTPException(413, str(exc)) from None
