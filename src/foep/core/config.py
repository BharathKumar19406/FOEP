import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional, Union

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator, ConfigDict

logger = logging.getLogger(__name__)


class GitHubConfig(BaseModel):
    enabled: bool = False
    api_token: Optional[SecretStr] = None

class TwitterConfig(BaseModel):
    enabled: bool = False
    bearer_token: SecretStr = Field(default="")
    api_key: SecretStr = Field(default="")
    api_key_secret: SecretStr = Field(default="")
    access_token: SecretStr = Field(default="")
    access_token_secret: SecretStr = Field(default="")

class LinkedInConfig(BaseModel):
    enabled: bool = False

class HIBPConfig(BaseModel):
    enabled: bool = Field(default=False)
    api_key: str = Field(default="")
    mock_mode: bool = Field(default=False)

class VirustotalConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""

class ShodanConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""

class IPGeolocationConfig(BaseModel):
    enabled: bool = True

class WHOISHistoryConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""

class ArchiveOrgConfig(BaseModel):
    enabled: bool = True

class DeHashedConfig(BaseModel):
    enabled: bool = False
    email: Optional[str] = None
    api_key: Optional[SecretStr] = None


class GitLabConfig(BaseModel):
    enabled: bool = False


class Neo4jConfig(BaseModel):
    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    password: SecretStr = Field(default=SecretStr(""))
    database: str = "neo4j"


class OTXConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""


class AbuseIPDBConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""


class CensysConfig(BaseModel):
    enabled: bool = False
    api_id: str = ""
    api_secret: str = ""


class URLScanConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""


class DumpStarConfig(BaseModel):
    enabled: bool = False
    api_key: str = ""


class RedactionConfig(BaseModel):
    redact_emails: bool = True
    redact_ips: bool = True
    redact_names: bool = False
    redact_usernames: bool = False
    preserve_internal_ips: bool = True
    allowlist_domains: list[str] = Field(default_factory=list)
    blocklist_domains: list[str] = Field(default_factory=list)


class CredibilityConfig(BaseModel):
    max_corroboration_bonus: int = 20
    max_threat_boost: int = 25
    malware_boost: int = 15
    c2_boost: int = 15
    cve_boost: int = 10
    age_penalty_per_day: int = 2
    age_grace_days: int = 30
    max_age_penalty: int = 30
    conflict_penalty: int = 15
    min_credibility: int = 10


class ThreatMaskingConfig(BaseModel):
    enabled: bool = True
    confidence_threshold: int = 50
    fade_factor: float = 0.25
    max_hops: int = 2
    isolate_cases: bool = True


class FOEPConfig(BaseModel):
    """
    Main configuration model for FOEP.
    """
    model_config = ConfigDict(populate_by_name=True)

    case_id: Optional[str] = None
    investigator: Optional[str] = None
    github: GitHubConfig = Field(default_factory=GitHubConfig)
    twitter: TwitterConfig = Field(default_factory=TwitterConfig)
    linkedin: LinkedInConfig = Field(default_factory=LinkedInConfig)
    hibp: HIBPConfig = Field(default_factory=HIBPConfig)
    dehashed: DeHashedConfig = Field(default_factory=DeHashedConfig)
    gitlab: GitLabConfig = Field(default_factory=GitLabConfig)
    neo4j: Neo4jConfig = Field(default_factory=Neo4jConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    credibility: CredibilityConfig = Field(default_factory=CredibilityConfig)
    threat_masking: ThreatMaskingConfig = Field(default_factory=ThreatMaskingConfig)
    case_defaults: Dict[str, Any] = Field(default_factory=dict)
    virustotal: VirustotalConfig = Field(default_factory=VirustotalConfig)
    shodan: ShodanConfig = Field(default_factory=ShodanConfig)
    otx: OTXConfig = Field(default_factory=OTXConfig)
    abuseipdb: AbuseIPDBConfig = Field(default_factory=AbuseIPDBConfig)
    censys: CensysConfig = Field(default_factory=CensysConfig)
    urlscan: URLScanConfig = Field(default_factory=URLScanConfig)
    dumpstar: DumpStarConfig = Field(default_factory=DumpStarConfig)
    ipgeolocation: IPGeolocationConfig = Field(default_factory=IPGeolocationConfig)
    whois_history: WHOISHistoryConfig = Field(default_factory=WHOISHistoryConfig)
    archiveorg: ArchiveOrgConfig = Field(default_factory=ArchiveOrgConfig)

    @field_validator("github", mode="before")
    @classmethod
    def load_github_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "GITHUB_API_TOKEN" in os.environ:
            v["api_token"] = os.environ["GITHUB_API_TOKEN"]
        if "GITHUB_ENABLED" in os.environ:
            v["enabled"] = os.environ["GITHUB_ENABLED"].lower() in ("true", "1", "yes")
        return v

    @field_validator("twitter", mode="before")
    @classmethod
    def load_twitter_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "TWITTER_BEARER_TOKEN" in os.environ:
            v["bearer_token"] = os.environ["TWITTER_BEARER_TOKEN"]
        if "TWITTER_ENABLED" in os.environ:
            v["enabled"] = os.environ["TWITTER_ENABLED"].lower() in ("true", "1", "yes")
        return v

    @field_validator("hibp", mode="before")
    @classmethod
    def load_hibp_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "HIBP_API_KEY" in os.environ:
            v["api_key"] = os.environ["HIBP_API_KEY"]
        if "HIBP_ENABLED" in os.environ:
            v["enabled"] = os.environ["HIBP_ENABLED"].lower() in ("true", "1", "yes")
        return v

    @field_validator("dehashed", mode="before")
    @classmethod
    def load_dehashed_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "DEHASHED_EMAIL" in os.environ:
            v["email"] = os.environ["DEHASHED_EMAIL"]
        if "DEHASHED_API_KEY" in os.environ:
            v["api_key"] = os.environ["DEHASHED_API_KEY"]
        if "DEHASHED_ENABLED" in os.environ:
            v["enabled"] = os.environ["DEHASHED_ENABLED"].lower() in ("true", "1", "yes")
        return v

    @field_validator("neo4j", mode="before")
    @classmethod
    def load_neo4j_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "NEO4J_URI" in os.environ:
            v["uri"] = os.environ["NEO4J_URI"]
        if "NEO4J_USERNAME" in os.environ:
            v["username"] = os.environ["NEO4J_USERNAME"]
        if "NEO4J_PASSWORD" in os.environ:
            v["password"] = os.environ["NEO4J_PASSWORD"]
        if "NEO4J_DATABASE" in os.environ:
            v["database"] = os.environ["NEO4J_DATABASE"]
        return v

    @field_validator("virustotal", mode="before")
    @classmethod
    def load_virustotal_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "VIRUSTOTAL_API_KEY" in os.environ:
            v["api_key"] = os.environ["VIRUSTOTAL_API_KEY"]
        return v

    @field_validator("shodan", mode="before")
    @classmethod
    def load_shodan_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "SHODAN_API_KEY" in os.environ:
            v["api_key"] = os.environ["SHODAN_API_KEY"]
        return v

    @field_validator("otx", mode="before")
    @classmethod
    def load_otx_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "OTX_API_KEY" in os.environ:
            v["api_key"] = os.environ["OTX_API_KEY"]
        return v

    @field_validator("abuseipdb", mode="before")
    @classmethod
    def load_abuseipdb_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "ABUSEIPDB_API_KEY" in os.environ:
            v["api_key"] = os.environ["ABUSEIPDB_API_KEY"]
        return v

    @field_validator("censys", mode="before")
    @classmethod
    def load_censys_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "CENSYS_API_ID" in os.environ:
            v["api_id"] = os.environ["CENSYS_API_ID"]
        if "CENSYS_API_SECRET" in os.environ:
            v["api_secret"] = os.environ["CENSYS_API_SECRET"]
        return v

    @field_validator("urlscan", mode="before")
    @classmethod
    def load_urlscan_env(cls, v: Any) -> Dict[str, Any]:
        v = dict(v) if isinstance(v, dict) else {}
        if "URLSCAN_API_KEY" in os.environ:
            v["api_key"] = os.environ["URLSCAN_API_KEY"]
        return v


def load_config(config_path: Optional[Union[str, Path]] = None) -> FOEPConfig:
    """
    Load FOEP configuration from YAML file.

    Args:
        config_path: Path to config.yaml (default: ./config/config.yaml)

    Returns:
        Validated FOEPConfig instance.
    """
    if config_path is None:
        config_path = Path("config") / "config.yaml"
    else:
        config_path = Path(config_path)

    config_data = {}
    if config_path.exists():
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                config_data = yaml.safe_load(f) or {}
            logger.info(f"Loaded configuration from {config_path}")
        except Exception as e:
            logger.warning(f"Failed to load config file {config_path}: {e}")
    else:
        logger.info(f"Config file not found at {config_path}, using defaults")

    # Create config instance (env vars override file)
    config = FOEPConfig(**config_data)

    logger.debug("FOEP configuration loaded with settings:")
    logger.debug(f"  GitHub enabled: {config.github.enabled}")
    logger.debug(f"  Twitter enabled: {config.twitter.enabled}")
    logger.debug(f"  HIBP enabled: {config.hibp.enabled}")
    logger.debug(f"  DeHashed enabled: {config.dehashed.enabled}")
    logger.debug(f"  Neo4j URI: {config.neo4j.uri}")
    logger.debug(
        f"  Redaction: emails={config.redaction.redact_emails}, IPs={config.redaction.redact_ips}"
    )

    return config
