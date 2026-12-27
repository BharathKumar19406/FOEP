"""
Core orchestration for FOEP.
Manages configuration and end-to-end pipeline execution.
"""

from .config import load_config
from .director import AgentResult, AgentTask, FOEPDirector
from .pipeline import FOEPPipeline

__all__ = [
    "load_config",
    "FOEPPipeline",
    "FOEPDirector",
    "AgentTask",
    "AgentResult",
]
