import os
from typing import Dict, Any
from dataclasses import dataclass
from pathlib import Path

@dataclass
class DatabaseConfig:
    """Database configuration"""
    path: str = "./data/secureintel.db"
    backup_enabled: bool = True
    backup_interval: int = 24  # hours
    max_backups: int = 7
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class DatabaseConfig:
    path: str = "./data/secureintel.db"
    backup_enabled: bool = True
    backup_interval: int = 24  # hours
    max_backups: int = 7


@dataclass
class ScannerConfig:
    nmap_enabled: bool = True
    nuclei_enabled: bool = True
    nikto_enabled: bool = True
    openvas_enabled: bool = False
    nessus_enabled: bool = False

    nmap_path: str = "nmap"
    nuclei_path: str = "nuclei"
    nikto_path: str = "nikto"

    scan_timeout: int = 3600
    max_concurrent_scans: int = 5


@dataclass
class AIConfig:
    openai_api_key: str = ""
    model: str = "gpt-3.5-turbo"
    embedding_model: str = "text-embedding-ada-002"
    max_tokens: int = 1000
    temperature: float = 0.1

    chroma_persist_dir: str = "./data/chroma_db"
    chunk_size: int = 1000
    chunk_overlap: int = 200


@dataclass
class SecurityConfig:
    jwt_secret: str = "your-secret-key-change-in-production"
    jwt_expiry: int = 24
    api_key_required: bool = True
    rate_limit_requests: int = 100
    rate_limit_window: int = 900


@dataclass
class NetworkConfig:
    python_host: str = "localhost"
    python_port: int = 8000
    nodejs_host: str = "localhost"
    nodejs_port: int = 3000

    redis_url: str = "redis://localhost:6379"
    neo4j_url: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "password"


@dataclass
class AppConfig:
    debug: bool = False
    log_level: str = "INFO"
    data_dir: str = "./data"
    temp_dir: str = "./temp"
    reports_dir: str = "./reports"

    database: DatabaseConfig = DatabaseConfig()
    scanners: ScannerConfig = ScannerConfig()
    ai: AIConfig = AIConfig()
    security: SecurityConfig = SecurityConfig()
    network: NetworkConfig = NetworkConfig()


# Global configuration instance
config = AppConfig()


def load_config_from_env() -> None:
    """Load configuration overrides from environment variables."""
    if os.getenv("DB_PATH"):
        config.database.path = os.getenv("DB_PATH")

    if os.getenv("OPENAI_API_KEY"):
        config.ai.openai_api_key = os.getenv("OPENAI_API_KEY")

    if os.getenv("JWT_SECRET"):
        config.security.jwt_secret = os.getenv("JWT_SECRET")

    if os.getenv("PYTHON_PORT"):
        try:
            config.network.python_port = int(os.getenv("PYTHON_PORT"))
        except ValueError:
            pass

    if os.getenv("NODEJS_PORT"):
        try:
            config.network.nodejs_port = int(os.getenv("NODEJS_PORT"))
        except ValueError:
            pass

    if os.getenv("REDIS_URL"):
        config.network.redis_url = os.getenv("REDIS_URL")

    if os.getenv("DEBUG"):
        config.debug = os.getenv("DEBUG").lower() == "true"


def ensure_directories() -> None:
    dirs = [
        config.data_dir,
        config.temp_dir,
        config.reports_dir,
        Path(config.database.path).parent,
        config.ai.chroma_persist_dir,
    ]

    for d in dirs:
        Path(d).mkdir(parents=True, exist_ok=True)


def get_config() -> AppConfig:
    return config


# Initialize on import
load_config_from_env()
ensure_directories()
