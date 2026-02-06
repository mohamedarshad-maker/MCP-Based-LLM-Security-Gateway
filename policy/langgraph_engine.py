"""
LangGraph Policy Engine - Tier 3

Orchestrates security decisions using a state machine approach.
Aggregates results from Tier 1 and Tier 2, applies policies, and generates
explainable final decisions.

Latency target: 5-20ms
"""

import time
import asyncio
import uuid
from typing import TypedDict, Annotated, List, Optional, Dict, Any
from datetime import datetime
import logging

from langgraph.graph import StateGraph, END
from langgraph.graph.message import add_messages

from models import (
    Tier1Result, Tier2Result, SecurityDecision, Decision,
    ThreatType, ThreatLevel, AuditRecord
)

logger = logging.getLogger(__name__)


class SecurityState(TypedDict):
    """State for the security decision graph."""
    request_id: str
    user_id: str
    session_id: str
    input_text: str
    tier1_result: Optional[Tier1Result]
    tier2_result: Optional[Tier2Result]
    needs_tier2: bool
    final_decision: Optional[SecurityDecision]
    audit_record: Optional[AuditRecord]
    start_time: float
    policy_overrides: Dict[str, Any]


class PolicyEngine:
    """
    LangGraph-based policy orchestration engine.
    
    Responsibilities:
    - Aggregate detection results from Tier 1 and Tier 2
    - Apply configurable security policies
    - Track session state for multi-turn attacks
    - Make final allow/block decisions
    - Generate audit trails
    """
    
    def __init__(
        self,
        block_threshold: float = 0.9,
        allow_threshold: float = 0.3,
        policies: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize the policy engine.
        
        Args:
            block_threshold: Confidence above which to block
            allow_threshold: Confidence below which to allow
            policies: Optional policy configuration
        """
        self.block_threshold = block_threshold
        self.allow_threshold = allow_threshold
        self.policies = policies or {}
        self._graph = self._build_graph()
        
    def _build_graph(self) -> StateGraph:
        """Build the LangGraph state machine."""
        # Create the graph
        workflow = StateGraph(SecurityState)
        
        # Add nodes
        workflow.add_node("evaluate_tier1", self._evaluate_tier1)
        workflow.add_node("check_escalation", self._check_escalation)
        workflow.add_node("evaluate_tier2", self._evaluate_tier2)
        workflow.add_node("apply_policy", self._apply_policy)
        workflow.add_node("generate_decision", self._generate_decision)
        workflow.add_node("create_audit", self._create_audit)
        
        # Define edges
        workflow.set_entry_point("evaluate_tier1")
        workflow.add_edge("evaluate_tier1", "check_escalation")
        
        # Conditional edge for tier 2 escalation
        workflow.add_conditional_edges(
            "check_escalation",
            self._should_escalate,
            {
                True: "evaluate_tier2",
                False: "apply_policy"
            }
        )
        
        workflow.add_edge("evaluate_tier2", "apply_policy")
        workflow.add_edge("apply_policy", "generate_decision")
        workflow.add_edge("generate_decision", "create_audit")
        workflow.add_edge("create_audit", END)
        
        return workflow.compile()
        
    def _evaluate_tier1(self, state: SecurityState) -> SecurityState:
        """Evaluate Tier 1 results."""
        tier1 = state.get("tier1_result")
        
        if not tier1:
            state["needs_tier2"] = False
            return state
            
        # Determine if escalation is needed
        confidence = tier1.max_confidence
        
        if confidence >= self.block_threshold:
            state["needs_tier2"] = False
        elif confidence <= self.allow_threshold:
            state["needs_tier2"] = False
        else:
            state["needs_tier2"] = True
            
        return state
        
    def _check_escalation(self, state: SecurityState) -> SecurityState:
        """Check if Tier 2 escalation is needed."""
        # Already determined in evaluate_tier1
        return state
        
    def _should_escalate(self, state: SecurityState) -> bool:
        """Decide whether to escalate to Tier 2."""
        return state.get("needs_tier2", False) and state.get("tier2_result") is not None
        
    def _evaluate_tier2(self, state: SecurityState) -> SecurityState:
        """Evaluate Tier 2 results."""
        # Tier 2 result is already in state if it was performed
        return state
        
    def _apply_policy(self, state: SecurityState) -> SecurityState:
        """Apply configured policies to the detection results."""
        tier1 = state.get("tier1_result")
        tier2 = state.get("tier2_result")
        
        # Get policy overrides
        overrides = state.get("policy_overrides", {})
        
        # Apply user/session specific policies
        if overrides.get("always_allow"):
            state["final_decision"] = SecurityDecision(
                allowed=True,
                decision=Decision.ALLOW,
                reasoning="Policy override: always_allow",
                confidence=0.0
            )
            return state
            
        if overrides.get("always_block"):
            state["final_decision"] = SecurityDecision(
                allowed=False,
                decision=Decision.BLOCK,
                reasoning="Policy override: always_block",
                confidence=1.0
            )
            return state
            
        return state
        
    def _generate_decision(self, state: SecurityState) -> SecurityState:
        """Generate the final security decision."""
        if state.get("final_decision"):
            return state
            
        tier1 = state.get("tier1_result")
        tier2 = state.get("tier2_result")
        
        # Aggregate confidences
        confidence = 0.0
        threat_type = ThreatType.NONE
        threat_level = ThreatLevel.NONE
        reasoning_parts = []
        
        if tier1:
            confidence = max(confidence, tier1.max_confidence)
            if tier1.primary_threat != ThreatType.NONE:
                threat_type = tier1.primary_threat
            reasoning_parts.append(
                f"Tier1: {tier1.primary_threat.value} ({tier1.max_confidence:.2f})"
            )
            
        if tier2:
            # Weight Tier 2 higher for ambiguous cases
            if tier2.confidence > confidence:
                confidence = tier2.confidence
                threat_type = tier2.threat_type
                threat_level = tier2.threat_level
            reasoning_parts.append(
                f"Tier2: {tier2.threat_type.value} ({tier2.confidence:.2f})"
            )
            if tier2.reasoning:
                reasoning_parts.append(f"Analysis: {tier2.reasoning}")
                
        # Make decision
        if confidence >= self.block_threshold:
            decision = Decision.BLOCK
            allowed = False
        elif confidence <= self.allow_threshold:
            decision = Decision.ALLOW
            allowed = True
        else:
            # Conservative for ambiguous cases
            decision = Decision.BLOCK
            allowed = False
            reasoning_parts.append("Blocked due to ambiguous risk level")
            
        # Calculate total latency
        total_latency = 0.0
        if tier1:
            total_latency += tier1.total_latency_ms
        if tier2:
            total_latency += tier2.latency_ms
            
        state["final_decision"] = SecurityDecision(
            allowed=allowed,
            decision=decision,
            threat_type=threat_type,
            threat_level=threat_level,
            confidence=confidence,
            reasoning=" | ".join(reasoning_parts),
            tier1_result=tier1,
            tier2_result=tier2,
            total_latency_ms=total_latency,
            request_id=state.get("request_id", str(uuid.uuid4())),
            timestamp=datetime.utcnow()
        )
        
        return state
        
    def _create_audit(self, state: SecurityState) -> SecurityState:
        """Create an audit record for the decision."""
        import hashlib
        
        decision = state.get("final_decision")
        tier1 = state.get("tier1_result")
        tier2 = state.get("tier2_result")
        
        if not decision:
            return state
            
        # Hash the input for privacy
        input_hash = hashlib.sha256(
            state.get("input_text", "").encode()
        ).hexdigest()
        
        state["audit_record"] = AuditRecord(
            request_id=decision.request_id,
            timestamp=decision.timestamp,
            user_id=state.get("user_id", "unknown"),
            session_id=state.get("session_id", "unknown"),
            request_type="prompt_validation",
            input_hash=input_hash,
            decision=decision.decision,
            threat_type=decision.threat_type,
            threat_level=decision.threat_level,
            confidence=decision.confidence,
            reasoning=decision.reasoning,
            tier1_latency_ms=tier1.total_latency_ms if tier1 else 0.0,
            tier2_latency_ms=tier2.latency_ms if tier2 else None,
            total_latency_ms=decision.total_latency_ms,
            blocked=not decision.allowed
        )
        
        return state
        
    async def evaluate(
        self,
        input_text: str,
        tier1_result: Optional[Tier1Result],
        tier2_result: Optional[Tier2Result] = None,
        user_id: str = "unknown",
        session_id: str = "unknown",
        policy_overrides: Optional[Dict[str, Any]] = None
    ) -> SecurityDecision:
        """
        Evaluate detection results and make a security decision.
        
        Args:
            input_text: Original input text
            tier1_result: Results from Tier 1 detectors
            tier2_result: Optional results from Tier 2 analyzer
            user_id: User identifier
            session_id: Session identifier
            policy_overrides: Optional policy overrides
            
        Returns:
            SecurityDecision with final assessment
        """
        start_time = time.perf_counter()
        
        # Build initial state
        initial_state: SecurityState = {
            "request_id": str(uuid.uuid4()),
            "user_id": user_id,
            "session_id": session_id,
            "input_text": input_text,
            "tier1_result": tier1_result,
            "tier2_result": tier2_result,
            "needs_tier2": False,
            "final_decision": None,
            "audit_record": None,
            "start_time": start_time,
            "policy_overrides": policy_overrides or {}
        }
        
        # Run the graph
        final_state = await asyncio.to_thread(
            lambda: self._graph.invoke(initial_state)
        )
        
        decision = final_state.get("final_decision")
        if decision:
            # Add policy engine latency
            policy_latency = (time.perf_counter() - start_time) * 1000
            decision.total_latency_ms += policy_latency
            
        return decision
        
    def needs_tier2(self, tier1_result: Tier1Result) -> bool:
        """Check if Tier 2 escalation is needed based on Tier 1 results."""
        confidence = tier1_result.max_confidence
        return self.allow_threshold < confidence < self.block_threshold
