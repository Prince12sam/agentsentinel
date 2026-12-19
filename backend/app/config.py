"""Application settings, loaded from environment variables (see .env.example)."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    env: str = Field(default="development", alias="ENV")
    api_key: str = Field(default="change-me", alias="AGENTSENTINEL_API_KEY")
    database_url: str = Field(default="sqlite:///./data/agentsentinel.db", alias="DATABASE_URL")
    correlation_window_seconds: int = Field(default=900, alias="CORRELATION_WINDOW_SECONDS")
    alert_min_confidence: int = Field(default=30, alias="ALERT_MIN_CONFIDENCE")
    webhook_url: str = Field(default="http://backend:8000/mock/webhook", alias="WEBHOOK_URL")
    webhook_secret: str = Field(default="", alias="WEBHOOK_SECRET")
    webhook_timeout_seconds: float = Field(default=5.0, alias="WEBHOOK_TIMEOUT_SECONDS")
    webhook_attempts: int = Field(default=3, alias="WEBHOOK_ATTEMPTS")
    webhook_backoff_seconds: float = Field(default=0.5, alias="WEBHOOK_BACKOFF_SECONDS")
    # Used for the link in webhook payloads.
    console_url: str = Field(default="http://localhost:5173", alias="CONSOLE_URL")
    quarantine_root: Path = Field(default=Path("../sample-workspace"), alias="QUARANTINE_ROOT")
    fingerprint_salt: str = Field(default="", alias="FINGERPRINT_SALT")
    cors_origins: str = Field(default="http://localhost:5173", alias="CORS_ORIGINS")
    # Local default assumes the backend runs from backend/; Docker sets /app/sample-data.
    sample_data_dir: Path = Field(default=Path("../sample-data"), alias="SAMPLE_DATA_DIR")
    # Replay sample-data once when the database has no events (Docker turns this on for a one-command demo).
    demo_seed_on_start: bool = Field(default=False, alias="DEMO_SEED_ON_START")
    # A shared, publicly reachable demo (the Vercel deployment sets this). The console then says that
    # anyone with the link can change the demo data.
    public_demo: bool = Field(default=False, alias="PUBLIC_DEMO")
    max_body_bytes: int = Field(default=1024 * 1024, alias="MAX_BODY_BYTES")
    max_batch_events: int = Field(default=10_000, alias="MAX_BATCH_EVENTS")
    max_future_skew_seconds: int = Field(default=300, alias="MAX_FUTURE_SKEW_SECONDS")

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def sqlite_path(self) -> Path | None:
        """Filesystem path of the SQLite database, or None for other backends / in-memory."""
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            return None
        raw = self.database_url[len(prefix):]
        if not raw or raw == ":memory:":
            return None
        return Path(raw)

    def _persisted_secret(self, configured: str, filename: str) -> str:
        """Return the configured value, or create a random one and persist it next to the database."""
        if configured:
            return configured
        db_path = self.sqlite_path
        path = (db_path.parent if db_path else Path("./data")) / filename
        if path.exists():
            return path.read_text(encoding="utf-8").strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        value = secrets.token_hex(32)
        path.write_text(value, encoding="utf-8")
        return value

    def resolve_fingerprint_salt(self) -> str:
        """Stable across restarts so that secret fingerprints stay comparable."""
        return self._persisted_secret(self.fingerprint_salt, ".fingerprint_salt")

    def resolve_webhook_secret(self) -> str:
        """HMAC key for X-AgentSentinel-Signature. Never returned by the API."""
        return self._persisted_secret(self.webhook_secret, ".webhook_secret")


@lru_cache
def get_settings() -> Settings:
    return Settings()
