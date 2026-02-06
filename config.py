"""
MCP Security Gateway - Configuration Management
"""

from pydantic_settings import BaseSettings
from pydantic import Field
from typing import Optional
from functools import lru_cache


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # API Keys
    groq_api_key: str = Field(..., env="GROQ_API_KEY")
    
    # Database
    database_url: str = Field(
        default="sqlite+aiosqlite:///./security_gateway.db",
        env="DATABASE_URL"
    )
    
    # Redis (Optional)
    redis_url: Optional[str] = Field(default=None, env="REDIS_URL")
    
    # Server
    mcp_server_host: str = Field(default="0.0.0.0", env="MCP_SERVER_HOST")
    mcp_server_port: int = Field(default=8000, env="MCP_SERVER_PORT")
    
    # Detection Thresholds
    tier1_block_threshold: float = Field(default=0.9, env="TIER1_BLOCK_THRESHOLD")
    tier1_allow_threshold: float = Field(default=0.3, env="TIER1_ALLOW_THRESHOLD")
    
    # Logging
    log_level: str = Field(default="INFO", env="LOG_LEVEL")
    
    # Model Configuration
    deberta_model_name: str = Field(
        default="protectai/deberta-v3-base-prompt-injection",
        env="DEBERTA_MODEL_NAME"
    )
    groq_model_name: str = Field(
        default="llama-3.1-70b-versatile",
        env="GROQ_MODEL_NAME"
    )
    
    # Skills Path
    skills_path: str = Field(default="./skills", env="SKILLS_PATH")
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
