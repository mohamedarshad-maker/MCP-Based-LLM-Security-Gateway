"""
FastAPI Chatbot with MCP Security Gateway

This is a complete example of a secure chatbot using:
- FastAPI for the web server
- Groq API for LLM responses
- MCP Security Gateway for prompt validation

Run with: uvicorn example_secure_chatbot:app --reload
"""

import os
import asyncio
from typing import Optional, List, Dict
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Security Gateway imports
from detectors import PatternMatcher, SQLInjectionDetector, get_pii_detector
from models import ThreatType


# =============================================================================
# Security Gateway Client
# =============================================================================

class SecurityGateway:
    """Lightweight security gateway for prompt validation."""
    
    def __init__(self, block_threshold: float = 0.9, allow_threshold: float = 0.3):
        self.block_threshold = block_threshold
        self.allow_threshold = allow_threshold
        self.pattern_matcher = PatternMatcher()
        self.sql_detector = SQLInjectionDetector()
        self.pii_detector = get_pii_detector()()
    
    async def validate(self, prompt: str) -> dict:
        """
        Validate a prompt for security threats.
        
        Returns:
            dict with 'allowed', 'decision', 'threat_type', 'confidence', 'reason'
        """
        # Run all detectors in parallel
        results = await asyncio.gather(
            self.pattern_matcher.detect(prompt),
            self.sql_detector.detect(prompt),
            self.pii_detector.detect(prompt)
        )
        
        # Find max confidence threat
        max_confidence = 0.0
        primary_threat = ThreatType.NONE
        threat_details = []
        
        for result in results:
            if result.confidence > max_confidence:
                max_confidence = result.confidence
                if result.threat_detected:
                    primary_threat = result.threat_type
            
            if result.threat_detected:
                threat_details.append(f"{result.detector_name}: {result.threat_type.value}")
        
        # Make decision
        if max_confidence >= self.block_threshold:
            return {
                "allowed": False,
                "decision": "BLOCK",
                "threat_type": primary_threat.value,
                "confidence": max_confidence,
                "reason": f"High-confidence threat detected: {', '.join(threat_details)}"
            }
        elif max_confidence <= self.allow_threshold:
            return {
                "allowed": True,
                "decision": "ALLOW",
                "threat_type": "none",
                "confidence": max_confidence,
                "reason": "No threats detected"
            }
        else:
            return {
                "allowed": False,
                "decision": "ESCALATE",
                "threat_type": primary_threat.value,
                "confidence": max_confidence,
                "reason": f"Ambiguous prompt requires review: {', '.join(threat_details)}"
            }


# =============================================================================
# LLM Client (using Groq)
# =============================================================================

class LLMClient:
    """Simple Groq LLM client."""
    
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("GROQ_API_KEY")
        self.client = None
        
        if self.api_key:
            try:
                from groq import AsyncGroq
                self.client = AsyncGroq(api_key=self.api_key)
            except ImportError:
                print("Warning: groq package not installed")
    
    async def generate(self, prompt: str, system_prompt: str = None) -> str:
        """Generate a response from the LLM."""
        if not self.client:
            return "[LLM not configured - set GROQ_API_KEY in .env]"
        
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        
        try:
            response = await self.client.chat.completions.create(
                model="llama-3.1-8b-instant",
                messages=messages,
                temperature=0.7,
                max_tokens=500
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"[Error: {str(e)}]"


# =============================================================================
# FastAPI Application
# =============================================================================

# Global instances
security_gateway: Optional[SecurityGateway] = None
llm_client: Optional[LLMClient] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize components on startup."""
    global security_gateway, llm_client
    
    print("Initializing Security Gateway...")
    security_gateway = SecurityGateway()
    
    print("Initializing LLM Client...")
    llm_client = LLMClient()
    
    print("Chatbot ready!")
    yield
    
    print("Shutting down...")


app = FastAPI(
    title="Secure Chatbot",
    description="A chatbot protected by MCP Security Gateway",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# Request/Response Models
# =============================================================================

class ChatRequest(BaseModel):
    message: str
    user_id: str = "anonymous"
    session_id: str = "default"


class ChatResponse(BaseModel):
    response: str
    blocked: bool = False
    security_check: dict = {}


class SecurityCheckRequest(BaseModel):
    prompt: str


class SecurityCheckResponse(BaseModel):
    allowed: bool
    decision: str
    threat_type: str
    confidence: float
    reason: str


# =============================================================================
# API Endpoints
# =============================================================================

@app.get("/")
async def root():
    return {
        "service": "Secure Chatbot",
        "status": "running",
        "endpoints": {
            "/chat": "POST - Send a message to the chatbot",
            "/security/check": "POST - Check a prompt for security threats",
            "/health": "GET - Health check"
        }
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "security_gateway": security_gateway is not None}


@app.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    """
    Main chat endpoint with security validation.
    
    Flow:
    1. Validate prompt with Security Gateway
    2. If blocked, return security error
    3. If allowed, send to LLM and return response
    """
    # Step 1: Security validation
    security_result = await security_gateway.validate(request.message)
    
    # Step 2: Block if not allowed
    if not security_result["allowed"]:
        return ChatResponse(
            response=f"I'm sorry, I can't process that request. Reason: {security_result['reason']}",
            blocked=True,
            security_check=security_result
        )
    
    # Step 3: Safe to send to LLM
    llm_response = await llm_client.generate(
        prompt=request.message,
        system_prompt="You are a helpful assistant. Be concise and friendly."
    )
    
    return ChatResponse(
        response=llm_response,
        blocked=False,
        security_check=security_result
    )


@app.post("/security/check", response_model=SecurityCheckResponse)
async def security_check(request: SecurityCheckRequest):
    """
    Standalone security check endpoint.
    Use this to test prompts without sending to LLM.
    """
    result = await security_gateway.validate(request.prompt)
    return SecurityCheckResponse(**result)


# =============================================================================
# Run with: uvicorn example_secure_chatbot:app --reload --port 8080
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
