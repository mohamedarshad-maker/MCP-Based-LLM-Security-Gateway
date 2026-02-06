"""
MCP Security Gateway API Server

This server exposes the security gateway as a REST API that your
Streamlit chatbot (or any other application) can call.

Run with:
    python security_api_server.py

Or with uvicorn:
    uvicorn security_api_server:app --host 0.0.0.0 --port 8000 --reload

API Endpoints:
    POST /validate - Validate a prompt for security threats
    GET  /health   - Health check
"""

import asyncio
from contextlib import asynccontextmanager
from typing import Optional, List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from detectors import PatternMatcher, SQLInjectionDetector, get_pii_detector
from models import ThreatType


# =============================================================================
# Request/Response Models
# =============================================================================

class ValidateRequest(BaseModel):
    """Request to validate a prompt."""
    prompt: str
    user_id: Optional[str] = "anonymous"
    session_id: Optional[str] = "default"


class ThreatInfo(BaseModel):
    """Information about a detected threat."""
    detector: str
    threat_type: str
    confidence: float


class ValidateResponse(BaseModel):
    """Response from validation."""
    allowed: bool
    decision: str  # ALLOW, BLOCK, ESCALATE
    confidence: float
    threat_type: str
    reason: str
    threats: List[ThreatInfo] = []
    latency_ms: float


# =============================================================================
# Security Gateway
# =============================================================================

class SecurityGateway:
    """Security gateway for prompt validation."""
    
    def __init__(self, block_threshold: float = 0.9, allow_threshold: float = 0.3):
        self.block_threshold = block_threshold
        self.allow_threshold = allow_threshold
        self.pattern_matcher = PatternMatcher()
        self.sql_detector = SQLInjectionDetector()
        self.pii_detector = get_pii_detector()()
        print("Security Gateway initialized")
    
    async def validate(self, prompt: str) -> dict:
        """Validate a prompt for security threats."""
        import time
        start = time.perf_counter()
        
        # Run all detectors in parallel
        results = await asyncio.gather(
            self.pattern_matcher.detect(prompt),
            self.sql_detector.detect(prompt),
            self.pii_detector.detect(prompt)
        )
        
        # Analyze results
        max_confidence = 0.0
        primary_threat = ThreatType.NONE
        threats = []
        
        for result in results:
            if result.confidence > max_confidence:
                max_confidence = result.confidence
                if result.threat_detected:
                    primary_threat = result.threat_type
            
            if result.threat_detected:
                threats.append(ThreatInfo(
                    detector=result.detector_name,
                    threat_type=result.threat_type.value,
                    confidence=round(result.confidence, 3)
                ))
        
        # Make decision
        if max_confidence >= self.block_threshold:
            decision = "BLOCK"
            allowed = False
            reason = f"High-confidence threat: {primary_threat.value}"
        elif max_confidence <= self.allow_threshold:
            decision = "ALLOW"
            allowed = True
            reason = "No threats detected"
        else:
            decision = "ESCALATE"
            allowed = False  # Be conservative
            reason = f"Ambiguous prompt ({max_confidence:.0%}) - requires review"
        
        latency = (time.perf_counter() - start) * 1000
        
        return ValidateResponse(
            allowed=allowed,
            decision=decision,
            confidence=round(max_confidence, 3),
            threat_type=primary_threat.value,
            reason=reason,
            threats=threats,
            latency_ms=round(latency, 1)
        )


# =============================================================================
# FastAPI Application
# =============================================================================

gateway: Optional[SecurityGateway] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize on startup."""
    global gateway
    print("Starting Security Gateway API Server...")
    gateway = SecurityGateway()
    print("Server ready! Listening on http://0.0.0.0:8000")
    yield
    print("Shutting down...")


app = FastAPI(
    title="MCP Security Gateway API",
    description="REST API for LLM security validation",
    version="1.0.0",
    lifespan=lifespan
)

# Allow CORS for Streamlit and other frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify your Streamlit URL
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    """API information."""
    return {
        "service": "MCP Security Gateway API",
        "version": "1.0.0",
        "endpoints": {
            "POST /validate": "Validate a prompt for security threats",
            "GET /health": "Health check"
        },
        "example": {
            "url": "POST /validate",
            "body": {"prompt": "Your message here"}
        }
    }


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "gateway_active": gateway is not None
    }


@app.post("/validate", response_model=ValidateResponse)
async def validate_prompt(request: ValidateRequest):
    """
    Validate a prompt for security threats.
    
    Returns whether the prompt is safe to process.
    """
    if not gateway:
        raise HTTPException(status_code=503, detail="Gateway not initialized")
    
    result = await gateway.validate(request.prompt)
    return result


# =============================================================================
# Run Server
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info"
    )
