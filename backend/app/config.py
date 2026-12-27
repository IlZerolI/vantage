import os
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    github_token: str = ""
    database_url: str = f"sqlite:///{BASE_DIR / 'vantage.db'}"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"


settings = Settings()
