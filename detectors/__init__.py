"""
Detectors package - Tier 1 and Tier 2 threat detection.

Use lazy imports to avoid spaCy/confection issues on systems without spaCy model.
"""

# Tier 1 Detectors (always available)
from detectors.pattern_matcher import PatternMatcher
from detectors.sql_injection_detector import SQLInjectionDetector

# Tier 2 Detector
from detectors.groq_analyzer import GroqAnalyzer


def get_deberta_detector():
    """Lazy import for DeBERTa detector."""
    from detectors.deberta_detector import DeBERTaDetector
    return DeBERTaDetector


def get_pii_detector():
    """Lazy import for PII detector (requires Presidio)."""
    from detectors.pii_detector import PIIDetector
    return PIIDetector


# For backwards compatibility
__all__ = [
    "PatternMatcher",
    "SQLInjectionDetector", 
    "GroqAnalyzer",
    "get_deberta_detector",
    "get_pii_detector",
]
