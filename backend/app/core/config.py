from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "AegisASM"
    environment: str = "development"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite+aiosqlite:///./aegisasm.db"
    secret_key: str = "change-this-secret-in-production"
    access_token_expire_minutes: int = 60
    refresh_token_expire_days: int = 14

    auto_create_tables: bool = True
    seed_demo_data: bool = True
    admin_email: str = "admin@aegisasm.com"
    admin_password: str = "ChangeMe123!"
    admin_name: str = "Aegis Administrator"
    organization_name: str = "AegisASM"

    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    object_storage_dir: str = "./data/reports"
    max_report_bytes: int = 64 * 1024 * 1024

    worker_enabled: bool = True
    worker_poll_seconds: float = 2.0

    scanner_python: str = "auto"
    scanner_root: str = "auto"
    scanner_main: str = "main.py"
    scanner_default_timeout: float = 10.0
    scanner_default_concurrency: int = 10
    scanner_default_max_duration: float = 900.0
    scanner_timeout_buffer_seconds: float = 120.0

    risk_kev_bonus: float = 0.75
    risk_new_bonus: float = 0.5
    risk_kev_floor: float = 70.0

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def storage_path(self) -> Path:
        path = Path(self.object_storage_dir)
        if not path.is_absolute():
            path = (BACKEND_ROOT / path).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
