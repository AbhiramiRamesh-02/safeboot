"""Configuration settings for Safebot platform."""

import os
from pathlib import Path
from typing import List
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseModel):
    # App
    PROJECT_NAME: str = "Safebot"
    VERSION: str = "0.1.0"
    ENVIRONMENT: str = os.getenv("SAFEBOT_ENV", "development")
    
    # Storage
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'safebot.db'}")
    EVIDENCE_DIR: Path = Path(os.getenv("EVIDENCE_DIR", str(BASE_DIR / "evidence_store")))
    AUDIT_LOG_PATH: Path = Path(os.getenv("AUDIT_LOG_PATH", str(BASE_DIR / "audit.jsonl")))
    
    # Sandbox and Safety Guardrails
    ALLOWED_TARGETS: List[str] = [
        "localhost",
        "127.0.0.1",
        "gateway",
        "api-gateway",
        "auth-service",
        "order-service",
        "payment-service",
        "inventory-service",
        "database",
        "postgres-db",
        "cache",
        "redis-cache",
        "message-queue",
        "rabbitmq-mq"
    ]
    SANDBOX_TIMEOUT_SECONDS: int = 10
    SANDBOX_MAX_MEMORY_MB: int = 256
    
    # Allowed sandbox tools whitelist
    WHITELISTED_TOOLS: List[str] = [
        "sha256_hash",
        "file_type_detect",
        "string_extraction",
        "static_metadata",
        "log_query",
        "dissect_header"
    ]
    
    # LLM Provider Configuration
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "deterministic") # "deterministic", "gemini", "groq", "openai", "anthropic", "ollama"
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    OLLAMA_ENDPOINT: str = os.getenv("OLLAMA_ENDPOINT", "http://localhost:11434")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3")
    
    # Resilience Experimentation Defaults
    DEFAULT_EXPERIMENT_DURATION_S: int = 15
    MAX_ERROR_RATE_ABORT: float = 0.85
    MAX_LATENCY_P95_ABORT_MS: int = 5000

settings = Settings()

# Ensure directories exist
settings.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
