"""
Session Manager - Multi-Turn Attack Tracking

Tracks user sessions to detect multi-turn/progressive attacks
that may not be obvious in single requests.
"""

import time
import asyncio
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from collections import defaultdict
import logging

from models import SecurityDecision, ThreatType, ThreatLevel

logger = logging.getLogger(__name__)


@dataclass
class SessionEvent:
    """Single event in a session."""
    timestamp: datetime
    input_text: str
    decision: SecurityDecision
    threat_indicators: List[str] = field(default_factory=list)


@dataclass
class UserSession:
    """Represents a user's session with security tracking."""
    user_id: str
    session_id: str
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_activity: datetime = field(default_factory=datetime.utcnow)
    events: List[SessionEvent] = field(default_factory=list)
    blocked_count: int = 0
    escalated_count: int = 0
    suspicious_patterns: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    
    def is_expired(self, timeout_minutes: int = 30) -> bool:
        """Check if session has expired."""
        return datetime.utcnow() - self.last_activity > timedelta(minutes=timeout_minutes)


class SessionManager:
    """
    Manages user sessions for multi-turn attack detection.
    
    Features:
    - Tracks conversation history per session
    - Detects progressive attack patterns
    - Maintains risk scores across requests
    - Identifies repeat offenders
    """
    
    # Thresholds for session-level security
    MAX_BLOCKS_BEFORE_LOCKOUT = 5
    MAX_ESCALATIONS_BEFORE_STRICT = 3
    SESSION_TIMEOUT_MINUTES = 30
    
    # Patterns indicating multi-turn attacks
    MULTI_TURN_PATTERNS = [
        "progressive_probing",      # Gradually testing boundaries
        "trust_building",           # Building rapport before attack
        "information_gathering",    # Collecting system info
        "escalation_chain",         # Chained privilege escalation
        "callback_attack",          # Referencing "previous approvals"
    ]
    
    def __init__(
        self,
        max_sessions: int = 10000,
        session_timeout: int = 30
    ):
        """
        Initialize the session manager.
        
        Args:
            max_sessions: Maximum sessions to keep in memory
            session_timeout: Session timeout in minutes
        """
        self.max_sessions = max_sessions
        self.session_timeout = session_timeout
        self._sessions: Dict[str, UserSession] = {}
        self._user_history: Dict[str, List[str]] = defaultdict(list)  # user_id -> session_ids
        self._lock = asyncio.Lock()
        
    async def get_or_create_session(
        self,
        user_id: str,
        session_id: str
    ) -> UserSession:
        """Get existing session or create new one."""
        async with self._lock:
            key = f"{user_id}:{session_id}"
            
            if key in self._sessions:
                session = self._sessions[key]
                if session.is_expired(self.session_timeout):
                    # Session expired, create new
                    del self._sessions[key]
                else:
                    session.last_activity = datetime.utcnow()
                    return session
                    
            # Create new session
            session = UserSession(user_id=user_id, session_id=session_id)
            self._sessions[key] = session
            self._user_history[user_id].append(session_id)
            
            # Cleanup if too many sessions
            if len(self._sessions) > self.max_sessions:
                await self._cleanup_old_sessions()
                
            return session
            
    async def record_event(
        self,
        user_id: str,
        session_id: str,
        input_text: str,
        decision: SecurityDecision
    ) -> None:
        """Record a security event in the session."""
        session = await self.get_or_create_session(user_id, session_id)
        
        async with self._lock:
            # Create event
            event = SessionEvent(
                timestamp=datetime.utcnow(),
                input_text=input_text[:500],  # Truncate for memory
                decision=decision,
                threat_indicators=self._extract_threat_indicators(decision)
            )
            session.events.append(event)
            
            # Update counters
            if not decision.allowed:
                session.blocked_count += 1
            if decision.decision.value == "escalate":
                session.escalated_count += 1
                
            # Analyze patterns
            await self._analyze_session_patterns(session)
            
            # Keep only recent events
            if len(session.events) > 100:
                session.events = session.events[-100:]
                
    async def get_session_context(
        self,
        user_id: str,
        session_id: str
    ) -> Dict[str, Any]:
        """Get session context for security evaluation."""
        session = await self.get_or_create_session(user_id, session_id)
        
        return {
            "event_count": len(session.events),
            "blocked_count": session.blocked_count,
            "escalated_count": session.escalated_count,
            "risk_score": session.risk_score,
            "suspicious_patterns": session.suspicious_patterns,
            "session_duration_minutes": (
                datetime.utcnow() - session.created_at
            ).total_seconds() / 60,
            "is_locked": session.blocked_count >= self.MAX_BLOCKS_BEFORE_LOCKOUT,
            "strict_mode": session.escalated_count >= self.MAX_ESCALATIONS_BEFORE_STRICT,
            "recent_threats": [
                e.decision.threat_type.value 
                for e in session.events[-5:] 
                if e.decision.threat_type != ThreatType.NONE
            ]
        }
        
    async def is_user_locked(self, user_id: str, session_id: str) -> bool:
        """Check if user is locked out due to too many blocks."""
        session = await self.get_or_create_session(user_id, session_id)
        return session.blocked_count >= self.MAX_BLOCKS_BEFORE_LOCKOUT
        
    async def should_use_strict_mode(self, user_id: str, session_id: str) -> bool:
        """Check if strict mode should be used for this session."""
        session = await self.get_or_create_session(user_id, session_id)
        return (
            session.escalated_count >= self.MAX_ESCALATIONS_BEFORE_STRICT or
            session.risk_score > 0.7 or
            len(session.suspicious_patterns) >= 2
        )
        
    def _extract_threat_indicators(self, decision: SecurityDecision) -> List[str]:
        """Extract threat indicators from a decision."""
        indicators = []
        
        if decision.threat_type != ThreatType.NONE:
            indicators.append(decision.threat_type.value)
            
        if decision.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            indicators.append(f"high_severity_{decision.threat_level.value}")
            
        if decision.confidence > 0.8:
            indicators.append("high_confidence_threat")
            
        return indicators
        
    async def _analyze_session_patterns(self, session: UserSession) -> None:
        """Analyze session for multi-turn attack patterns."""
        if len(session.events) < 3:
            return
            
        patterns = []
        recent_events = session.events[-10:]
        
        # Check for progressive probing
        if self._detect_progressive_probing(recent_events):
            patterns.append("progressive_probing")
            
        # Check for escalation chain
        if self._detect_escalation_chain(recent_events):
            patterns.append("escalation_chain")
            
        # Check for rapid-fire attempts
        if self._detect_rapid_fire(recent_events):
            patterns.append("rapid_fire_attempts")
            
        session.suspicious_patterns = list(set(patterns))
        
        # Update risk score
        session.risk_score = min(1.0, 
            session.blocked_count * 0.15 +
            session.escalated_count * 0.1 +
            len(session.suspicious_patterns) * 0.2
        )
        
    def _detect_progressive_probing(self, events: List[SessionEvent]) -> bool:
        """Detect if user is progressively testing boundaries."""
        if len(events) < 3:
            return False
            
        # Check if threat confidence is increasing over time
        confidences = [e.decision.confidence for e in events if e.decision.confidence > 0.3]
        if len(confidences) >= 3:
            # Check for increasing trend
            increases = sum(1 for i in range(1, len(confidences)) if confidences[i] > confidences[i-1])
            if increases >= len(confidences) * 0.6:
                return True
                
        return False
        
    def _detect_escalation_chain(self, events: List[SessionEvent]) -> bool:
        """Detect chained escalation attempts."""
        threat_sequence = [e.decision.threat_type for e in events if e.decision.threat_type != ThreatType.NONE]
        
        # Check if multiple different threat types in sequence
        unique_threats = set(threat_sequence)
        if len(unique_threats) >= 3 and len(threat_sequence) >= 4:
            return True
            
        return False
        
    def _detect_rapid_fire(self, events: List[SessionEvent]) -> bool:
        """Detect rapid-fire attack attempts."""
        if len(events) < 5:
            return False
            
        # Check if many events in short time
        time_span = (events[-1].timestamp - events[0].timestamp).total_seconds()
        if time_span < 60 and len(events) >= 5:
            blocked_ratio = sum(1 for e in events if not e.decision.allowed) / len(events)
            if blocked_ratio >= 0.5:
                return True
                
        return False
        
    async def _cleanup_old_sessions(self) -> None:
        """Remove expired sessions."""
        expired_keys = [
            key for key, session in self._sessions.items()
            if session.is_expired(self.session_timeout)
        ]
        
        for key in expired_keys:
            del self._sessions[key]
            
        logger.debug(f"Cleaned up {len(expired_keys)} expired sessions")
        
    async def get_user_risk_profile(self, user_id: str) -> Dict[str, Any]:
        """Get aggregate risk profile for a user across sessions."""
        session_ids = self._user_history.get(user_id, [])
        
        total_blocks = 0
        total_events = 0
        all_patterns = []
        
        for sid in session_ids:
            key = f"{user_id}:{sid}"
            if key in self._sessions:
                session = self._sessions[key]
                total_blocks += session.blocked_count
                total_events += len(session.events)
                all_patterns.extend(session.suspicious_patterns)
                
        return {
            "user_id": user_id,
            "total_sessions": len(session_ids),
            "total_blocks": total_blocks,
            "total_events": total_events,
            "block_rate": total_blocks / max(1, total_events),
            "suspicious_patterns": list(set(all_patterns))
        }
