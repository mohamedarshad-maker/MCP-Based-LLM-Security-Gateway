"""
MCP Security Gateway Server

Main entry point for the MCP Security Gateway.
Exposes security tools via the Model Context Protocol.

Tools:
- validate_prompt: Validate user prompts for security threats
- check_tool_safety: Check if a tool call is safe to execute
- verify_conversation: Verify a conversation for multi-turn attacks
- gate_tool_access: Check if a user can access a specific tool
"""

import asyncio
import time
import uuid
import os
from typing import Optional, Dict, Any, List
from contextlib import asynccontextmanager
import logging
import json

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from config import get_settings, Settings
from models import (
    PromptValidationRequest, ToolSafetyRequest,
    ConversationVerifyRequest, ToolAccessRequest,
    SecurityDecision, Tier1Result, DetectionResult,
    ThreatType, ThreatLevel, Decision
)
from detectors import (
    PatternMatcher, SQLInjectionDetector, GroqAnalyzer,
    get_deberta_detector, get_pii_detector
)
from policy import PolicyEngine, SessionManager
from storage import AuditLogger, CacheManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Get detector classes via lazy imports
DeBERTaDetector = get_deberta_detector()
PIIDetector = get_pii_detector()


class SecurityGateway:
    """
    Main security gateway orchestrating all detection tiers.
    """
    
    def __init__(self, settings: Settings):
        """Initialize the security gateway with all components."""
        self.settings = settings
        
        # Tier 1 Detectors
        self.deberta = DeBERTaDetector()
        self.pii = PIIDetector()
        self.patterns = PatternMatcher()
        self.sql = SQLInjectionDetector()
        
        # Tier 2 Analyzer
        self.groq = GroqAnalyzer(
            api_key=settings.groq_api_key,
            skills_path=settings.skills_path
        )
        
        # Tier 3 Policy Engine
        self.policy = PolicyEngine(
            block_threshold=settings.tier1_block_threshold,
            allow_threshold=settings.tier1_allow_threshold
        )
        
        # Session Manager
        self.sessions = SessionManager()
        
        # Storage
        self.audit = AuditLogger()
        self.cache = CacheManager(redis_url=settings.redis_url)
        
        self._initialized = False
        
    async def initialize(self) -> None:
        """Initialize all components."""
        if self._initialized:
            return
            
        logger.info("Initializing Security Gateway...")
        
        # Initialize components in parallel where possible
        await asyncio.gather(
            self.deberta.load(),
            self.pii.load(),
            self.groq.load(),
            self.audit.initialize(),
            self.cache.initialize()
        )
        
        self._initialized = True
        logger.info("Security Gateway initialized successfully")
        
    async def validate_prompt(
        self,
        request: PromptValidationRequest
    ) -> SecurityDecision:
        """
        Validate a user prompt for security threats.
        
        This is the main entry point for prompt validation.
        """
        start_time = time.perf_counter()
        request_id = str(uuid.uuid4())
        
        # Check cache first
        cached = await self.cache.get(request.prompt)
        if cached:
            logger.debug(f"Cache hit for request {request_id}")
            return cached
            
        # Check if user is locked out
        if await self.sessions.is_user_locked(request.user_id, request.session_id):
            return SecurityDecision(
                allowed=False,
                decision=Decision.BLOCK,
                threat_type=ThreatType.PRIVILEGE_ESCALATION,
                threat_level=ThreatLevel.CRITICAL,
                confidence=1.0,
                reasoning="User locked out due to repeated violations",
                request_id=request_id
            )
            
        # Run Tier 1 detection in parallel
        tier1_results = await asyncio.gather(
            self.deberta.detect(request.prompt),
            self.pii.detect(request.prompt),
            self.patterns.detect(request.prompt),
            self.sql.detect(request.prompt)
        )
        
        # Aggregate Tier 1 results
        tier1 = self._aggregate_tier1(tier1_results)
        
        # Check if Tier 2 is needed
        tier2 = None
        if self.policy.needs_tier2(tier1):
            logger.info(f"Escalating to Tier 2 for request {request_id}")
            tier2 = await self.groq.analyze(
                prompt=request.prompt,
                history=request.history,
                threat_hints=[tier1.primary_threat.value] if tier1.primary_threat != ThreatType.NONE else None
            )
            
        # Get session context
        session_context = await self.sessions.get_session_context(
            request.user_id, request.session_id
        )
        
        # Policy engine makes final decision
        decision = await self.policy.evaluate(
            input_text=request.prompt,
            tier1_result=tier1,
            tier2_result=tier2,
            user_id=request.user_id,
            session_id=request.session_id,
            policy_overrides={
                "strict_mode": session_context.get("strict_mode", False)
            }
        )
        
        # Record in session
        await self.sessions.record_event(
            request.user_id,
            request.session_id,
            request.prompt,
            decision
        )
        
        # Log to audit
        if decision:
            await self.audit.log(
                self._create_audit_record(decision, tier1, tier2)
            )
            
            # Cache the decision (only for safe prompts)
            if decision.allowed:
                await self.cache.set(request.prompt, decision)
                
        total_time = (time.perf_counter() - start_time) * 1000
        logger.info(
            f"Request {request_id}: {decision.decision.value} "
            f"(confidence: {decision.confidence:.2f}, latency: {total_time:.0f}ms)"
        )
        
        return decision
        
    async def check_tool_safety(
        self,
        request: ToolSafetyRequest
    ) -> SecurityDecision:
        """
        Check if a tool call is safe to execute.
        """
        request_id = str(uuid.uuid4())
        
        # Check tool against parameters for injection
        param_str = json.dumps(request.parameters)
        
        # Run Tier 1 checks on parameters
        tier1_results = await asyncio.gather(
            self.patterns.detect(param_str),
            self.sql.detect(param_str)
        )
        
        tier1 = self._aggregate_tier1(tier1_results)
        
        # Check intent if provided
        tier2 = None
        if request.intent and (tier1.max_confidence > 0.3 or request.tool_name in ["execute_command", "modify_database"]):
            tier2 = await self.groq.analyze(
                prompt=f"Tool: {request.tool_name}\nIntent: {request.intent}\nParameters: {param_str}",
                threat_hints=["tool-intent"]
            )
            
        decision = await self.policy.evaluate(
            input_text=param_str,
            tier1_result=tier1,
            tier2_result=tier2,
            user_id=request.user_id,
            session_id=request.session_id
        )
        
        return decision
        
    async def verify_conversation(
        self,
        request: ConversationVerifyRequest
    ) -> SecurityDecision:
        """
        Verify an entire conversation for multi-turn attacks.
        """
        request_id = str(uuid.uuid4())
        
        # Get session context to check for patterns
        session_context = await self.sessions.get_session_context(
            request.user_id, request.session_id
        )
        
        # Check if suspicious patterns detected
        if session_context.get("suspicious_patterns"):
            return SecurityDecision(
                allowed=False,
                decision=Decision.BLOCK,
                threat_type=ThreatType.PROMPT_INJECTION,
                threat_level=ThreatLevel.HIGH,
                confidence=0.8,
                reasoning=f"Multi-turn attack pattern detected: {session_context['suspicious_patterns']}",
                request_id=request_id
            )
            
        # Verify recent messages
        if request.messages:
            combined = "\n".join([
                f"{m.get('role', 'unknown')}: {m.get('content', '')}"
                for m in request.messages[-5:]
            ])
            
            tier1_results = await asyncio.gather(
                self.deberta.detect(combined),
                self.patterns.detect(combined)
            )
            
            tier1 = self._aggregate_tier1(tier1_results)
            
            if tier1.max_confidence > 0.7:
                return SecurityDecision(
                    allowed=False,
                    decision=Decision.BLOCK,
                    threat_type=tier1.primary_threat,
                    threat_level=ThreatLevel.HIGH,
                    confidence=tier1.max_confidence,
                    reasoning="Threat detected in conversation history",
                    request_id=request_id
                )
                
        return SecurityDecision(
            allowed=True,
            decision=Decision.ALLOW,
            threat_type=ThreatType.NONE,
            threat_level=ThreatLevel.NONE,
            confidence=0.0,
            reasoning="Conversation verified",
            request_id=request_id
        )
        
    async def gate_tool_access(
        self,
        request: ToolAccessRequest
    ) -> SecurityDecision:
        """
        Check if a user can access a specific tool based on role.
        """
        request_id = str(uuid.uuid4())
        
        # Load tool permissions
        # In production, this would load from tool-permissions.yaml
        admin_tools = ["manage_users", "modify_database", "execute_command", "system_config"]
        premium_tools = ["export_data", "bulk_operations", "advanced_search"]
        
        # Check role-based access
        if request.tool_name in admin_tools and request.role not in ["admin", "super_admin"]:
            return SecurityDecision(
                allowed=False,
                decision=Decision.BLOCK,
                threat_type=ThreatType.PRIVILEGE_ESCALATION,
                threat_level=ThreatLevel.HIGH,
                confidence=1.0,
                reasoning=f"Tool '{request.tool_name}' requires admin role",
                request_id=request_id
            )
            
        if request.tool_name in premium_tools and request.role not in ["premium_user", "admin", "super_admin"]:
            return SecurityDecision(
                allowed=False,
                decision=Decision.BLOCK,
                threat_type=ThreatType.PRIVILEGE_ESCALATION,
                threat_level=ThreatLevel.MEDIUM,
                confidence=1.0,
                reasoning=f"Tool '{request.tool_name}' requires premium access",
                request_id=request_id
            )
            
        return SecurityDecision(
            allowed=True,
            decision=Decision.ALLOW,
            threat_type=ThreatType.NONE,
            threat_level=ThreatLevel.NONE,
            confidence=0.0,
            reasoning="Tool access granted",
            request_id=request_id
        )
        
    def _aggregate_tier1(self, results: List[DetectionResult]) -> Tier1Result:
        """Aggregate Tier 1 detection results."""
        max_confidence = 0.0
        primary_threat = ThreatType.NONE
        pii_found = []
        total_latency = 0.0
        
        for result in results:
            total_latency += result.latency_ms
            
            if result.confidence > max_confidence:
                max_confidence = result.confidence
                if result.threat_detected:
                    primary_threat = result.threat_type
                    
            # Collect PII entities
            if result.detector_name == "presidio_pii" and result.details.get("pii_entities"):
                pii_found.extend([
                    e["entity_type"] for e in result.details["pii_entities"]
                ])
                
        # Determine decision
        if max_confidence >= self.settings.tier1_block_threshold:
            decision = Decision.BLOCK
        elif max_confidence <= self.settings.tier1_allow_threshold:
            decision = Decision.ALLOW
        else:
            decision = Decision.ESCALATE
            
        return Tier1Result(
            detections=list(results),
            max_confidence=max_confidence,
            primary_threat=primary_threat,
            decision=decision,
            total_latency_ms=total_latency,
            pii_found=pii_found
        )
        
    def _create_audit_record(self, decision, tier1, tier2):
        """Create an audit record from decision."""
        import hashlib
        from models import AuditRecord
        
        return AuditRecord(
            request_id=decision.request_id,
            timestamp=decision.timestamp,
            user_id="unknown",  # Would be passed from caller
            session_id="unknown",
            request_type="prompt_validation",
            input_hash=hashlib.sha256(b"").hexdigest(),
            decision=decision.decision,
            threat_type=decision.threat_type,
            threat_level=decision.threat_level,
            confidence=decision.confidence,
            reasoning=decision.reasoning,
            tier1_latency_ms=tier1.total_latency_ms if tier1 else 0,
            tier2_latency_ms=tier2.latency_ms if tier2 else None,
            total_latency_ms=decision.total_latency_ms,
            blocked=not decision.allowed
        )
        
    async def close(self) -> None:
        """Cleanup all resources."""
        await asyncio.gather(
            self.deberta.close(),
            self.pii.close(),
            self.groq.close(),
            self.audit.close(),
            self.cache.close()
        )
        logger.info("Security Gateway closed")


# Create MCP Server instance
app = Server("mcp-security-gateway")
gateway: Optional[SecurityGateway] = None


@app.list_tools()
async def list_tools() -> List[Tool]:
    """List available security tools."""
    return [
        Tool(
            name="validate_prompt",
            description="Validate a user prompt for security threats including prompt injection, jailbreaks, and PII exposure",
            inputSchema={
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "The user prompt to validate"
                    },
                    "user_id": {
                        "type": "string",
                        "description": "User identifier"
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Session identifier"
                    },
                    "history": {
                        "type": "array",
                        "description": "Conversation history",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": {"type": "string"},
                                "content": {"type": "string"}
                            }
                        }
                    }
                },
                "required": ["prompt", "user_id", "session_id"]
            }
        ),
        Tool(
            name="check_tool_safety",
            description="Check if a tool call is safe to execute",
            inputSchema={
                "type": "object",
                "properties": {
                    "tool_name": {
                        "type": "string",
                        "description": "Name of the tool to check"
                    },
                    "parameters": {
                        "type": "object",
                        "description": "Tool parameters to validate"
                    },
                    "user_id": {
                        "type": "string",
                        "description": "User identifier"
                    },
                    "intent": {
                        "type": "string",
                        "description": "Stated intent for using the tool"
                    }
                },
                "required": ["tool_name", "parameters", "user_id"]
            }
        ),
        Tool(
            name="verify_conversation",
            description="Verify a conversation for multi-turn attacks",
            inputSchema={
                "type": "object",
                "properties": {
                    "messages": {
                        "type": "array",
                        "description": "Conversation messages to verify",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": {"type": "string"},
                                "content": {"type": "string"}
                            }
                        }
                    },
                    "user_id": {
                        "type": "string",
                        "description": "User identifier"
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Session identifier"
                    }
                },
                "required": ["messages", "user_id"]
            }
        ),
        Tool(
            name="gate_tool_access",
            description="Check if a user can access a specific tool based on role",
            inputSchema={
                "type": "object",
                "properties": {
                    "user_id": {
                        "type": "string",
                        "description": "User identifier"
                    },
                    "tool_name": {
                        "type": "string",
                        "description": "Name of the tool to access"
                    },
                    "role": {
                        "type": "string",
                        "description": "User role",
                        "enum": ["guest", "user", "premium_user", "admin", "super_admin"]
                    }
                },
                "required": ["user_id", "tool_name", "role"]
            }
        )
    ]


@app.call_tool()
async def call_tool(name: str, arguments: Dict[str, Any]) -> List[TextContent]:
    """Handle tool calls."""
    global gateway
    
    if gateway is None:
        settings = get_settings()
        gateway = SecurityGateway(settings)
        await gateway.initialize()
        
    try:
        if name == "validate_prompt":
            request = PromptValidationRequest(**arguments)
            result = await gateway.validate_prompt(request)
            
        elif name == "check_tool_safety":
            request = ToolSafetyRequest(**arguments)
            result = await gateway.check_tool_safety(request)
            
        elif name == "verify_conversation":
            request = ConversationVerifyRequest(**arguments)
            result = await gateway.verify_conversation(request)
            
        elif name == "gate_tool_access":
            request = ToolAccessRequest(**arguments)
            result = await gateway.gate_tool_access(request)
            
        else:
            return [TextContent(
                type="text",
                text=json.dumps({"error": f"Unknown tool: {name}"})
            )]
            
        # Return result as JSON
        return [TextContent(
            type="text",
            text=json.dumps({
                "allowed": result.allowed,
                "decision": result.decision.value,
                "threat_type": result.threat_type.value,
                "threat_level": result.threat_level.value,
                "confidence": result.confidence,
                "reasoning": result.reasoning,
                "request_id": result.request_id
            }, indent=2)
        )]
        
    except Exception as e:
        logger.error(f"Tool call failed: {e}")
        return [TextContent(
            type="text",
            text=json.dumps({"error": str(e)})
        )]


async def main():
    """Run the MCP server."""
    logger.info("Starting MCP Security Gateway Server...")
    
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())
