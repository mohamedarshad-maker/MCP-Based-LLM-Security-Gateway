"""
PII Detector - Tier 1

Detects Personally Identifiable Information using regex patterns
with optional Microsoft Presidio for enhanced detection.

Detects:
- Social Security Numbers (SSN)
- Email addresses
- Phone numbers
- Credit card numbers
- IP addresses
- And more...

Latency target: 10-20ms

Note: Falls back to regex-only mode if Presidio/spaCy is unavailable
(e.g., Python 3.14+ compatibility issues with Pydantic v1).
"""

import time
import asyncio
import re
from typing import List, Dict, Any, Optional
import logging

from models import DetectionResult, ThreatType

logger = logging.getLogger(__name__)

# Flag to track if Presidio is available
PRESIDIO_AVAILABLE = False
AnalyzerEngine = None
RecognizerResult = None

try:
    from presidio_analyzer import AnalyzerEngine as _AnalyzerEngine
    from presidio_analyzer import RecognizerResult as _RecognizerResult
    AnalyzerEngine = _AnalyzerEngine
    RecognizerResult = _RecognizerResult
    PRESIDIO_AVAILABLE = True
    logger.info("Presidio is available for PII detection")
except ImportError as e:
    logger.warning(f"Presidio not available, using regex fallback: {e}")
except Exception as e:
    logger.warning(f"Presidio initialization failed, using regex fallback: {e}")


class PIIDetector:
    """
    PII detector with Presidio (preferred) or regex fallback.
    
    Detects sensitive personal information that should not be
    processed by LLMs or logged.
    """
    
    # PII entities to detect
    DEFAULT_ENTITIES = [
        "CREDIT_CARD",
        "CRYPTO",
        "EMAIL_ADDRESS",
        "IBAN_CODE",
        "IP_ADDRESS",
        "NRP",  # National Registration Number
        "LOCATION",
        "PERSON",
        "PHONE_NUMBER",
        "MEDICAL_LICENSE",
        "URL",
        "US_BANK_NUMBER",
        "US_DRIVER_LICENSE",
        "US_ITIN",
        "US_PASSPORT",
        "US_SSN",
        "UK_NHS",
    ]
    
    # High-risk PII that should trigger blocking
    HIGH_RISK_ENTITIES = [
        "CREDIT_CARD",
        "US_SSN",
        "US_BANK_NUMBER",
        "US_PASSPORT",
        "IBAN_CODE",
    ]
    
    # Regex patterns for fallback PII detection
    REGEX_PATTERNS = {
        "US_SSN": re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
        "CREDIT_CARD": re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b'),
        "EMAIL_ADDRESS": re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
        "PHONE_NUMBER": re.compile(r'\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b'),
        "IP_ADDRESS": re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
        "URL": re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+'),
        "US_PASSPORT": re.compile(r'\b[A-Z]?\d{8,9}\b'),
        "UK_NHS": re.compile(r'\b\d{3}[-\s]?\d{3}[-\s]?\d{4}\b'),
        "IBAN_CODE": re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b'),
        "US_BANK_NUMBER": re.compile(r'\b\d{9,17}\b'),
        "US_DRIVER_LICENSE": re.compile(r'\b[A-Z]{1,2}\d{5,8}\b', re.IGNORECASE),
        "CRYPTO": re.compile(r'\b(?:0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b'),
    }
    
    def __init__(
        self,
        entities: Optional[List[str]] = None,
        language: str = "en",
        score_threshold: float = 0.7
    ):
        """
        Initialize the PII detector.
        
        Args:
            entities: List of entity types to detect (default: all)
            language: Language for analysis (default: 'en')
            score_threshold: Minimum confidence score (default: 0.7)
        """
        self.entities = entities or self.DEFAULT_ENTITIES
        self.language = language
        self.score_threshold = score_threshold
        self._analyzer = None
        self._loaded = False
        self._use_presidio = PRESIDIO_AVAILABLE
        
    async def load(self) -> None:
        """Load the PII analyzer asynchronously."""
        if self._loaded:
            return
            
        start_time = time.perf_counter()
        
        if self._use_presidio and AnalyzerEngine is not None:
            try:
                logger.info("Loading Presidio PII Analyzer")
                loop = asyncio.get_event_loop()
                await loop.run_in_executor(None, self._load_analyzer_sync)
                logger.info("Presidio Analyzer loaded successfully")
            except Exception as e:
                logger.warning(f"Failed to load Presidio, falling back to regex: {e}")
                self._use_presidio = False
        else:
            logger.info("Using regex-based PII detection (Presidio not available)")
            self._use_presidio = False
        
        load_time = (time.perf_counter() - start_time) * 1000
        logger.info(f"PII Analyzer ready in {load_time:.2f}ms (presidio={self._use_presidio})")
        self._loaded = True
        
    def _load_analyzer_sync(self) -> None:
        """Synchronous analyzer loading."""
        if AnalyzerEngine is not None:
            self._analyzer = AnalyzerEngine()
            
    async def detect(self, text: str) -> DetectionResult:
        """
        Analyze text for PII.
        
        Args:
            text: The input text to analyze
            
        Returns:
            DetectionResult with PII findings
        """
        if not self._loaded:
            await self.load()
            
        start_time = time.perf_counter()
        
        if self._use_presidio and self._analyzer is not None:
            # Use Presidio
            loop = asyncio.get_event_loop()
            results = await loop.run_in_executor(
                None, self._analyze_with_presidio, text
            )
            pii_found = self._process_presidio_results(results, text)
        else:
            # Use regex fallback
            pii_found = self._analyze_with_regex(text)
        
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        # Check for high-risk entities
        high_risk_found = any(
            r["entity_type"] in self.HIGH_RISK_ENTITIES 
            for r in pii_found
        )
        
        # Calculate overall confidence
        if pii_found:
            max_score = max(r["score"] for r in pii_found)
        else:
            max_score = 0.0
            
        threat_detected = len(pii_found) > 0
        
        return DetectionResult(
            detector_name="pii_detector",
            threat_detected=threat_detected,
            threat_type=ThreatType.PII_EXPOSURE if threat_detected else ThreatType.NONE,
            confidence=max_score,
            details={
                "pii_count": len(pii_found),
                "pii_entities": pii_found,
                "high_risk_found": high_risk_found,
                "entity_types": list(set(r["entity_type"] for r in pii_found)),
                "detection_method": "presidio" if self._use_presidio else "regex"
            },
            latency_ms=latency_ms
        )
        
    def _analyze_with_presidio(self, text: str) -> List:
        """Synchronous Presidio PII analysis."""
        return self._analyzer.analyze(
            text=text,
            entities=self.entities,
            language=self.language,
            score_threshold=self.score_threshold
        )
        
    def _analyze_with_regex(self, text: str) -> List[Dict[str, Any]]:
        """Regex-based PII detection fallback."""
        pii_found = []
        
        for entity_type, pattern in self.REGEX_PATTERNS.items():
            if entity_type not in self.entities:
                continue
                
            for match in pattern.finditer(text):
                entity_text = match.group()
                pii_found.append({
                    "entity_type": entity_type,
                    "score": 0.85,  # Fixed confidence for regex matches
                    "start": match.start(),
                    "end": match.end(),
                    "masked_value": self._mask_text(entity_text, entity_type),
                    "recognizer": "regex_fallback"
                })
                
        return pii_found
        
    def _process_presidio_results(
        self, 
        results: List,
        text: str
    ) -> List[Dict[str, Any]]:
        """Process Presidio results into structured format."""
        processed = []
        for result in results:
            # Extract the actual text (masked for security)
            entity_text = text[result.start:result.end]
            masked_text = self._mask_text(entity_text, result.entity_type)
            
            processed.append({
                "entity_type": result.entity_type,
                "score": result.score,
                "start": result.start,
                "end": result.end,
                "masked_value": masked_text,
                "recognizer": result.recognition_metadata.get("recognizer_name", "unknown")
                    if result.recognition_metadata else "presidio"
            })
            
        return processed
        
    def _mask_text(self, text: str, entity_type: str) -> str:
        """Mask sensitive text for logging."""
        if len(text) <= 4:
            return "*" * len(text)
        return text[:2] + "*" * (len(text) - 4) + text[-2:]
        
    async def redact(self, text: str) -> tuple[str, List[Dict[str, Any]]]:
        """
        Redact PII from text.
        
        Args:
            text: Text to redact
            
        Returns:
            Tuple of (redacted_text, list of redactions)
        """
        if not self._loaded:
            await self.load()
            
        # Detect PII first
        result = await self.detect(text)
        pii_entities = result.details.get("pii_entities", [])
        
        # Sort by position (reverse) to replace from end
        pii_entities = sorted(pii_entities, key=lambda x: x["start"], reverse=True)
        
        redacted = text
        redactions = []
        
        for entity in pii_entities:
            placeholder = f"<{entity['entity_type']}>"
            redacted = redacted[:entity["start"]] + placeholder + redacted[entity["end"]:]
            redactions.append({
                "entity_type": entity["entity_type"],
                "original_position": {"start": entity["start"], "end": entity["end"]},
                "replacement": placeholder
            })
            
        return redacted, redactions
        
    async def close(self) -> None:
        """Release resources."""
        self._analyzer = None
        self._loaded = False
        logger.info("PII Detector unloaded")
