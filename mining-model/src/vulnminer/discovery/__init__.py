"""Módulo de descubrimiento de microservicios y segmentación de código fuente (RF06, RF08)."""

from vulnminer.discovery.code_segmenter import segment_file
from vulnminer.discovery.project_scanner import (
    DiscoveryResult,
    SkippedFile,
    discover_project,
    restrict_to_paths,
)

__all__ = [
    "DiscoveryResult",
    "SkippedFile",
    "discover_project",
    "restrict_to_paths",
    "segment_file",
]
