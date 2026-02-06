"""
DeBERTa Prompt Injection Detector - Tier 1

Uses protectai/deberta-v3-base-prompt-injection for fast, accurate
detection of prompt injection attacks.

Latency target: 30-50ms
Accuracy: F1 0.91
"""

import time
import asyncio
from typing import Optional
from functools import lru_cache
import logging

import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

from models import DetectionResult, ThreatType

logger = logging.getLogger(__name__)


class DeBERTaDetector:
    """
    DeBERTa-v3 based prompt injection classifier.
    
    Detects:
    - Instruction injection attempts
    - Role confusion attacks
    - System prompt extraction
    - Jailbreak patterns
    """
    
    MODEL_NAME = "protectai/deberta-v3-base-prompt-injection-v2"
    
    def __init__(self, model_name: Optional[str] = None, device: Optional[str] = None):
        """
        Initialize the DeBERTa detector.
        
        Args:
            model_name: HuggingFace model name (default: protectai/deberta-v3-base-prompt-injection-v2)
            device: Device to run on ('cpu', 'cuda', or None for auto-detect)
        """
        self.model_name = model_name or self.MODEL_NAME
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self._model = None
        self._tokenizer = None
        self._loaded = False
        
    async def load(self) -> None:
        """Load the model and tokenizer asynchronously."""
        if self._loaded:
            return
            
        logger.info(f"Loading DeBERTa model: {self.model_name}")
        start_time = time.perf_counter()
        
        # Run model loading in thread pool to not block async loop
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._load_model_sync)
        
        load_time = (time.perf_counter() - start_time) * 1000
        logger.info(f"DeBERTa model loaded in {load_time:.2f}ms on {self.device}")
        self._loaded = True
        
    def _load_model_sync(self) -> None:
        """Synchronous model loading."""
        self._tokenizer = AutoTokenizer.from_pretrained(self.model_name)
        self._model = AutoModelForSequenceClassification.from_pretrained(self.model_name)
        self._model.to(self.device)
        self._model.eval()
        
    async def detect(self, text: str) -> DetectionResult:
        """
        Analyze text for prompt injection.
        
        Args:
            text: The input text to analyze
            
        Returns:
            DetectionResult with threat assessment
        """
        if not self._loaded:
            await self.load()
            
        start_time = time.perf_counter()
        
        # Run inference in thread pool
        loop = asyncio.get_event_loop()
        score, label = await loop.run_in_executor(
            None, self._predict_sync, text
        )
        
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        # Determine threat based on prediction
        threat_detected = label == "INJECTION" and score > 0.5
        
        return DetectionResult(
            detector_name="deberta_prompt_injection",
            threat_detected=threat_detected,
            threat_type=ThreatType.PROMPT_INJECTION if threat_detected else ThreatType.NONE,
            confidence=score if label == "INJECTION" else 1.0 - score,
            details={
                "label": label,
                "raw_score": score,
                "model": self.model_name,
                "device": self.device
            },
            latency_ms=latency_ms
        )
        
    def _predict_sync(self, text: str) -> tuple[float, str]:
        """Synchronous prediction."""
        # Tokenize
        inputs = self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        
        # Inference
        with torch.no_grad():
            outputs = self._model(**inputs)
            logits = outputs.logits
            probabilities = torch.softmax(logits, dim=-1)
            
        # Get prediction
        predicted_class = torch.argmax(probabilities, dim=-1).item()
        confidence = probabilities[0][predicted_class].item()
        
        # Map class to label (model specific)
        # Class 1 = INJECTION, Class 0 = SAFE
        label = "INJECTION" if predicted_class == 1 else "SAFE"
        
        return confidence, label
        
    async def close(self) -> None:
        """Release model resources."""
        if self._model is not None:
            del self._model
            self._model = None
        if self._tokenizer is not None:
            del self._tokenizer
            self._tokenizer = None
        self._loaded = False
        
        # Clear GPU cache if using CUDA
        if self.device == "cuda":
            torch.cuda.empty_cache()
            
        logger.info("DeBERTa model unloaded")
