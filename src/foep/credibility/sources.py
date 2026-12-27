from typing import Dict

SOURCE_REPUTATION_REGISTRY: Dict[str, int] = {
    "disk_image": 100,
    "volatility3": 100,
    "log_parser": 100,
    "plaso": 100,
    "github": 90,
    "gitlab": 85,
    "twitter": 70,
    "linkedin": 60,
    "hibp": 85,
    "dehashed": 80,
    "pastebin": 40,
    "reddit": 50,
    "facebook": 30,
    "telegram": 35,
    "shodan": 75,
    "censys": 75,
    "virustotal": 80,
    "urlscan": 70,
    "threatfox": 85,
    "openphish": 75,
    "entity_extractor": 95,
}


def update_source_reputation(source: str, score: int) -> None:
    """
    Update the credibility score for a source at runtime.

    Args:
        source: Source name (e.g., "github")
        score: New credibility score (0-100)

    Raises:
        ValueError: If score is out of range
    """
    if not (0 <= score <= 100):
        raise ValueError("Credibility score must be between 0 and 100")
    SOURCE_REPUTATION_REGISTRY[source] = score


def get_source_credibility(source: str, default: int = 50) -> int:
    """
    Get the credibility score for a source.

    Args:
        source: Source name
        default: Default score if source not found

    Returns:
        Credibility score (0-100)
    """
    return SOURCE_REPUTATION_REGISTRY.get(source, default)
