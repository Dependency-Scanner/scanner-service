"""Configuration settings for Scanner Service"""
from typing import Optional

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings"""
    
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    
    redis_url: str = "redis://localhost:6379"
    
    nvd_api_key: Optional[str] = None
    
    class Config:
        env_file = ".env"
        case_sensitive = False


settings = Settings()

