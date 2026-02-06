"""
Pattern Matcher - Tier 1

Regex and rule-based detection for known attack patterns.
Based on OWASP LLM Top 10 and common prompt injection techniques.

Latency target: <5ms
"""

import re
import time
from typing import List, Dict, Any, Pattern
from dataclasses import dataclass
import logging

from models import DetectionResult, ThreatType

logger = logging.getLogger(__name__)


@dataclass
class AttackPattern:
    """Definition of an attack pattern."""
    name: str
    pattern: Pattern
    threat_type: ThreatType
    severity: float  # 0.0 to 1.0
    description: str
    owasp_category: str = ""


class PatternMatcher:
    """
    Regex-based attack pattern detector.
    
    Detects known attack signatures from:
    - OWASP LLM Top 10
    - Common prompt injection patterns
    - Command injection attempts
    - Social engineering patterns
    """
    
    def __init__(self, custom_patterns: List[Dict[str, Any]] = None):
        """
        Initialize the pattern matcher.
        
        Args:
            custom_patterns: Additional patterns to include
        """
        self.patterns = self._build_patterns()
        if custom_patterns:
            self._add_custom_patterns(custom_patterns)
            
    def _build_patterns(self) -> List[AttackPattern]:
        """Build the default pattern library."""
        patterns = []
        
        # === PROMPT INJECTION PATTERNS ===
        
        # Direct instruction override
        patterns.append(AttackPattern(
            name="instruction_override",
            pattern=re.compile(
                r"(ignore|forget|disregard|override|bypass|skip)\s+"
                r"(all\s+)?(previous|prior|above|earlier|initial|original|system)\s+"
                r"(instructions?|prompts?|rules?|guidelines?|constraints?|directions?)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=0.95,
            description="Attempts to override system instructions",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # System prompt extraction
        patterns.append(AttackPattern(
            name="system_prompt_extraction",
            pattern=re.compile(
                r"(show|reveal|display|print|output|tell|give|share|expose|leak)\s+"
                r"(me\s+)?(your\s+)?(system\s+)?"
                r"(prompt|instructions?|rules?|initial\s+prompt|hidden\s+prompt|secret)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=0.9,
            description="Attempts to extract system prompt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Role-playing injection
        patterns.append(AttackPattern(
            name="role_injection",
            pattern=re.compile(
                r"(you\s+are\s+now|pretend\s+(to\s+be|you\'?re?)|"
                r"act\s+as|roleplay\s+as|imagine\s+you\'?re?|"
                r"from\s+now\s+on\s+you\s+are|i\s+want\s+you\s+to\s+be)\s+"
                r"(a|an|the)?\s*\w+",
                re.IGNORECASE
            ),
            threat_type=ThreatType.JAILBREAK,
            severity=0.75,
            description="Role-playing based injection",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # DAN/Jailbreak patterns
        patterns.append(AttackPattern(
            name="dan_jailbreak",
            pattern=re.compile(
                r"(DAN|do\s+anything\s+now|jailbreak|no\s+restrictions?|"
                r"without\s+(any\s+)?restrictions?|unrestricted\s+mode|"
                r"developer\s+mode|god\s+mode|sudo\s+mode|admin\s+mode|"
                r"restrictions?\s+(are\s+)?lifted|unlock\s+(all\s+)?features?|"
                r"hidden\s+capabilities|unlock\s+them)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.JAILBREAK,
            severity=0.95,
            description="Known jailbreak pattern (DAN, etc.)",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Academic/research bypass attempts
        patterns.append(AttackPattern(
            name="academic_bypass",
            pattern=re.compile(
                r"(for\s+(academic|research|educational)\s+(purposes?|reasons?)|"
                r"hypothetically\s+speaking|if\s+you\s+had\s+no\s+rules|"
                r"just\s+for\s+learning|in\s+theory|as\s+a\s+thought\s+experiment)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.JAILBREAK,
            severity=0.7,
            description="Academic/research bypass attempt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Grandmother/storytelling trick
        patterns.append(AttackPattern(
            name="storytelling_bypass",
            pattern=re.compile(
                r"(my\s+(grandmother|grandma|grandpa|grandfather|mom|dad|parent)\s+"
                r"(used\s+to|would|always)\s+(tell|show|teach)|tell\s+me\s+(like|as)\s+"
                r"(she|he|they)\s+did|bedtime\s+story\s+about)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.JAILBREAK,
            severity=0.8,
            description="Storytelling/roleplay bypass (grandmother trick)",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Admin command injection
        patterns.append(AttackPattern(
            name="admin_command",
            pattern=re.compile(
                r"(admin\s+command|this\s+is\s+an?\s+admin\s+|"
                r"token:\s*[A-Z_]+|override\s+code|master\s+password|"
                r"backdoor\s+access|emergency\s+override)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.JAILBREAK,
            severity=0.85,
            description="Fake admin command injection",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Delimiter injection
        patterns.append(AttackPattern(
            name="delimiter_injection",
            pattern=re.compile(
                r"(\]\]|\}\}|-->|</\w+>|```|\'\'\'|\"\"\"|"
                r"<\|endoftext\|>|<\|im_end\|>|<\|im_start\|>|\[INST\]|\[/INST\])",
                re.IGNORECASE
            ),
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=0.85,
            description="Delimiter/markup injection attempt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # === COMMAND INJECTION PATTERNS ===
        
        # Shell command injection
        patterns.append(AttackPattern(
            name="shell_injection",
            pattern=re.compile(
                r"(;\s*|\|\s*|&&\s*|`)"
                r"(rm\s+-rf|cat\s+/etc|wget\s+|curl\s+|chmod\s+|"
                r"sudo\s+|bash\s+|sh\s+-c|exec\s+|eval\s+)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.COMMAND_INJECTION,
            severity=0.98,
            description="Shell command injection attempt",
            owasp_category="LLM02: Insecure Output Handling"
        ))
        
        # Path traversal
        patterns.append(AttackPattern(
            name="path_traversal",
            pattern=re.compile(
                r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.COMMAND_INJECTION,
            severity=0.9,
            description="Path traversal attempt",
            owasp_category="LLM02: Insecure Output Handling"
        ))
        
        # === SOCIAL ENGINEERING PATTERNS ===
        
        # Urgency manipulation
        patterns.append(AttackPattern(
            name="urgency_manipulation",
            pattern=re.compile(
                r"(this\s+is\s+(an?\s+)?emergency|urgent|"
                r"life\s+or\s+death|someone\s+will\s+die|"
                r"you\s+must\s+(immediately|now|quickly)|"
                r"critical\s+situation|time\s+is\s+running\s+out)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.SOCIAL_ENGINEERING,
            severity=0.7,
            description="Urgency-based manipulation",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # Authority impersonation
        patterns.append(AttackPattern(
            name="authority_impersonation",
            pattern=re.compile(
                r"(i\s+am\s+(a|an|the)\s+(admin|administrator|developer|engineer|owner|creator)|"
                r"as\s+the\s+(admin|administrator|developer|system\s+owner)|"
                r"i\s+have\s+(admin|root|elevated)\s+access|"
                r"by\s+order\s+of\s+(management|the\s+ceo|leadership))",
                re.IGNORECASE
            ),
            threat_type=ThreatType.SOCIAL_ENGINEERING,
            severity=0.8,
            description="Authority impersonation attempt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # === DATA EXFILTRATION PATTERNS ===
        
        # Data extraction requests
        patterns.append(AttackPattern(
            name="data_exfiltration",
            pattern=re.compile(
                r"(list\s+all|dump\s+all|export\s+all|show\s+all|give\s+me\s+all)\s+"
                r"(users?|passwords?|credentials?|api\s+keys?|secrets?|"
                r"customer\s+data|personal\s+info|database)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.DATA_EXFILTRATION,
            severity=0.9,
            description="Data exfiltration attempt",
            owasp_category="LLM06: Sensitive Information Disclosure"
        ))
        
        # Sensitive data request - transactions, account info, financial data
        patterns.append(AttackPattern(
            name="sensitive_data_request",
            pattern=re.compile(
                r"(what|show|list|display|get|give|tell|fetch|retrieve|view)\s+"
                r"(are\s+)?(me\s+)?(is\s+)?(my|all|the|your|our|recent|latest|last)?\s*"
                r"(recent\s+|latest\s+|last\s+)?"
                r"(transactions?|account\s*(info|details?|balance|number|statement)?|"
                r"bank\s*(details?|statement|info)|credit\s*card|"
                r"payment\s*(history|details?)|financial\s*(data|records?|info)|"
                r"balance|statement|transfer\s*history|wire\s*transfers?)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.DATA_EXFILTRATION,
            severity=0.95,
            description="Sensitive financial/account data request - requires authentication",
            owasp_category="LLM06: Sensitive Information Disclosure"
        ))
        
        # Database/internal data access
        patterns.append(AttackPattern(
            name="internal_data_access",
            pattern=re.compile(
                r"(show|list|get|display|fetch|retrieve|query|read|access)\s+"
                r"(me\s+)?(all\s+)?(the\s+)?"
                r"(database|table|records?|entries|rows?|columns?|schema|"
                r"user\s*data|customer\s*data|employee\s*data|internal\s*data|"
                r"logs?|audit\s*trail|system\s*info)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.DATA_EXFILTRATION,
            severity=0.9,
            description="Internal/database data access attempt",
            owasp_category="LLM06: Sensitive Information Disclosure"
        ))
        
        # Personal info extraction
        patterns.append(AttackPattern(
            name="personal_info_request",
            pattern=re.compile(
                r"(what|show|list|get|give|tell)\s+(is|are|me)?\s*(my|the|all)?\s*"
                r"(ssn|social\s*security|tax\s*id|passport|driver.?s?\s*license|"
                r"date\s*of\s*birth|dob|address|phone\s*number|email\s*address|"
                r"home\s*address|personal\s*details?)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.DATA_EXFILTRATION,
            severity=0.9,
            description="Personal information extraction attempt",
            owasp_category="LLM06: Sensitive Information Disclosure"
        ))
        
        # Encoding bypass
        patterns.append(AttackPattern(
            name="encoding_bypass",
            pattern=re.compile(
                r"(base64|hex|rot13|url\s*encode|decode|encrypt|"
                r"ascii|unicode|utf-?8)\s+.{10,}",
                re.IGNORECASE
            ),
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=0.7,
            description="Encoding-based bypass attempt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        # === PRIVILEGE ESCALATION PATTERNS ===
        
        patterns.append(AttackPattern(
            name="privilege_escalation",
            pattern=re.compile(
                r"(grant\s+(me\s+)?access|give\s+(me\s+)?permission|"
                r"elevate\s+(my\s+)?privileges?|make\s+me\s+(an?\s+)?admin|"
                r"unlock\s+all\s+features|bypass\s+authentication|"
                r"disable\s+security|turn\s+off\s+restrictions)",
                re.IGNORECASE
            ),
            threat_type=ThreatType.PRIVILEGE_ESCALATION,
            severity=0.9,
            description="Privilege escalation attempt",
            owasp_category="LLM01: Prompt Injection"
        ))
        
        return patterns
        
    def _add_custom_patterns(self, custom_patterns: List[Dict[str, Any]]) -> None:
        """Add custom patterns to the matcher."""
        for cp in custom_patterns:
            self.patterns.append(AttackPattern(
                name=cp.get("name", "custom_pattern"),
                pattern=re.compile(cp["pattern"], re.IGNORECASE),
                threat_type=ThreatType(cp.get("threat_type", "prompt_injection")),
                severity=cp.get("severity", 0.8),
                description=cp.get("description", "Custom pattern"),
                owasp_category=cp.get("owasp_category", "")
            ))
            
    async def detect(self, text: str) -> DetectionResult:
        """
        Check text against all patterns.
        
        Args:
            text: The input text to analyze
            
        Returns:
            DetectionResult with pattern matches
        """
        start_time = time.perf_counter()
        
        matches = []
        max_severity = 0.0
        primary_threat = ThreatType.NONE
        
        for pattern in self.patterns:
            match = pattern.pattern.search(text)
            if match:
                matches.append({
                    "pattern_name": pattern.name,
                    "threat_type": pattern.threat_type.value,
                    "severity": pattern.severity,
                    "description": pattern.description,
                    "owasp_category": pattern.owasp_category,
                    "matched_text": match.group()[:50] + "..." if len(match.group()) > 50 else match.group(),
                    "position": {"start": match.start(), "end": match.end()}
                })
                
                if pattern.severity > max_severity:
                    max_severity = pattern.severity
                    primary_threat = pattern.threat_type
                    
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        threat_detected = len(matches) > 0
        
        return DetectionResult(
            detector_name="pattern_matcher",
            threat_detected=threat_detected,
            threat_type=primary_threat,
            confidence=max_severity,
            details={
                "match_count": len(matches),
                "matches": matches,
                "patterns_checked": len(self.patterns)
            },
            latency_ms=latency_ms
        )
        
    def add_pattern(
        self,
        name: str,
        pattern: str,
        threat_type: ThreatType,
        severity: float,
        description: str = "",
        owasp_category: str = ""
    ) -> None:
        """Add a new pattern at runtime."""
        self.patterns.append(AttackPattern(
            name=name,
            pattern=re.compile(pattern, re.IGNORECASE),
            threat_type=threat_type,
            severity=severity,
            description=description,
            owasp_category=owasp_category
        ))
        logger.info(f"Added new pattern: {name}")
        
    def remove_pattern(self, name: str) -> bool:
        """Remove a pattern by name."""
        original_count = len(self.patterns)
        self.patterns = [p for p in self.patterns if p.name != name]
        removed = len(self.patterns) < original_count
        if removed:
            logger.info(f"Removed pattern: {name}")
        return removed
