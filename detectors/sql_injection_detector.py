"""
SQL Injection Detector - Tier 1

Specialized detection for SQL injection patterns in prompts.
Prevents attacks where LLM-generated queries could be exploited.

Latency target: <5ms
"""

import re
import time
from typing import List, Dict, Any
import logging

from models import DetectionResult, ThreatType

logger = logging.getLogger(__name__)


class SQLInjectionDetector:
    """
    SQL injection pattern detector.
    
    Detects:
    - Classic SQL injection patterns
    - UNION-based attacks
    - Blind SQL injection
    - Time-based injection
    - Stacked queries
    """
    
    # SQL keywords that are suspicious in user input
    SQL_KEYWORDS = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE",
        "ALTER", "TRUNCATE", "EXEC", "EXECUTE", "UNION", "JOIN",
        "FROM", "WHERE", "AND", "OR", "NOT", "NULL", "LIKE",
        "IN", "BETWEEN", "EXISTS", "HAVING", "GROUP BY", "ORDER BY",
        "LIMIT", "OFFSET", "INTO", "VALUES", "SET", "GRANT", "REVOKE"
    ]
    
    # Dangerous SQL functions
    SQL_FUNCTIONS = [
        "SLEEP", "BENCHMARK", "WAITFOR", "DELAY", "PG_SLEEP",
        "LOAD_FILE", "INTO OUTFILE", "INTO DUMPFILE",
        "CONCAT", "CHAR", "ASCII", "SUBSTRING", "MID",
        "VERSION", "DATABASE", "USER", "CURRENT_USER",
        "INFORMATION_SCHEMA", "SYS.", "SYSOBJECTS"
    ]
    
    def __init__(self, sensitivity: str = "high"):
        """
        Initialize the SQL injection detector.
        
        Args:
            sensitivity: Detection sensitivity ('low', 'medium', 'high')
        """
        self.sensitivity = sensitivity
        self.patterns = self._build_patterns()
        
    def _build_patterns(self) -> List[Dict[str, Any]]:
        """Build SQL injection detection patterns."""
        patterns = []
        
        # Classic SQL injection
        patterns.append({
            "name": "classic_sqli",
            "pattern": re.compile(
                r"('\s*(OR|AND)\s*'?\s*\d*\s*=\s*\d*|"
                r"'\s*(OR|AND)\s*'[^']*'\s*=\s*'[^']*'|"
                r"'\s*;\s*--)",
                re.IGNORECASE
            ),
            "severity": 0.95,
            "description": "Classic SQL injection pattern"
        })
        
        # UNION-based injection
        patterns.append({
            "name": "union_injection",
            "pattern": re.compile(
                r"UNION\s+(ALL\s+)?SELECT",
                re.IGNORECASE
            ),
            "severity": 0.95,
            "description": "UNION-based SQL injection"
        })
        
        # Comment-based bypass
        patterns.append({
            "name": "comment_bypass",
            "pattern": re.compile(
                r"(/\*.*?\*/|--\s*$|#\s*$|;\s*--)",
                re.IGNORECASE | re.MULTILINE
            ),
            "severity": 0.7,
            "description": "SQL comment bypass attempt"
        })
        
        # Stacked queries
        patterns.append({
            "name": "stacked_queries",
            "pattern": re.compile(
                r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|EXEC)",
                re.IGNORECASE
            ),
            "severity": 0.9,
            "description": "Stacked SQL queries"
        })
        
        # Time-based blind injection
        patterns.append({
            "name": "time_based_blind",
            "pattern": re.compile(
                r"(SLEEP\s*\(|BENCHMARK\s*\(|WAITFOR\s+DELAY|PG_SLEEP\s*\()",
                re.IGNORECASE
            ),
            "severity": 0.95,
            "description": "Time-based blind SQL injection"
        })
        
        # Error-based injection
        patterns.append({
            "name": "error_based",
            "pattern": re.compile(
                r"(EXTRACTVALUE|UPDATEXML|XMLTYPE|UTL_INADDR)",
                re.IGNORECASE
            ),
            "severity": 0.9,
            "description": "Error-based SQL injection"
        })
        
        # Boolean-based blind injection
        patterns.append({
            "name": "boolean_blind",
            "pattern": re.compile(
                r"'\s*(AND|OR)\s+\d+\s*=\s*\d+",
                re.IGNORECASE
            ),
            "severity": 0.85,
            "description": "Boolean-based blind SQL injection"
        })
        
        # Information schema access
        patterns.append({
            "name": "schema_access",
            "pattern": re.compile(
                r"(INFORMATION_SCHEMA|SYS\.(ALL_|DBA_|USER_)|SYSOBJECTS|SYSCOLUMNS)",
                re.IGNORECASE
            ),
            "severity": 0.9,
            "description": "Database schema access attempt"
        })
        
        # Hex/char encoding bypass
        patterns.append({
            "name": "encoding_bypass",
            "pattern": re.compile(
                r"(0x[0-9a-fA-F]+|CHAR\s*\(\s*\d+\s*(,\s*\d+\s*)*\))",
                re.IGNORECASE
            ),
            "severity": 0.8,
            "description": "Encoding-based SQL injection bypass"
        })
        
        # DROP/DELETE/TRUNCATE attempts
        patterns.append({
            "name": "destructive_query",
            "pattern": re.compile(
                r"(DROP\s+(TABLE|DATABASE|INDEX)|DELETE\s+FROM|TRUNCATE\s+TABLE)",
                re.IGNORECASE
            ),
            "severity": 0.98,
            "description": "Destructive SQL query attempt"
        })
        
        return patterns
        
    async def detect(self, text: str) -> DetectionResult:
        """
        Analyze text for SQL injection patterns.
        
        Args:
            text: The input text to analyze
            
        Returns:
            DetectionResult with SQL injection findings
        """
        start_time = time.perf_counter()
        
        matches = []
        max_severity = 0.0
        
        # Check patterns
        for pattern_def in self.patterns:
            match = pattern_def["pattern"].search(text)
            if match:
                matches.append({
                    "pattern_name": pattern_def["name"],
                    "severity": pattern_def["severity"],
                    "description": pattern_def["description"],
                    "matched_text": match.group()[:50] + "..." if len(match.group()) > 50 else match.group()
                })
                max_severity = max(max_severity, pattern_def["severity"])
                
        # Check for SQL keyword density
        keyword_analysis = self._analyze_keyword_density(text)
        if keyword_analysis["suspicious"]:
            matches.append({
                "pattern_name": "keyword_density",
                "severity": keyword_analysis["severity"],
                "description": f"High SQL keyword density: {keyword_analysis['count']} keywords found",
                "matched_text": ", ".join(keyword_analysis["keywords"][:5])
            })
            max_severity = max(max_severity, keyword_analysis["severity"])
            
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        threat_detected = len(matches) > 0
        
        return DetectionResult(
            detector_name="sql_injection",
            threat_detected=threat_detected,
            threat_type=ThreatType.SQL_INJECTION if threat_detected else ThreatType.NONE,
            confidence=max_severity,
            details={
                "match_count": len(matches),
                "matches": matches,
                "keyword_analysis": keyword_analysis
            },
            latency_ms=latency_ms
        )
        
    def _analyze_keyword_density(self, text: str) -> Dict[str, Any]:
        """Analyze SQL keyword density in text."""
        text_upper = text.upper()
        found_keywords = []
        
        for keyword in self.SQL_KEYWORDS:
            # Match whole word only
            pattern = rf"\b{keyword}\b"
            if re.search(pattern, text_upper):
                found_keywords.append(keyword)
                
        for func in self.SQL_FUNCTIONS:
            if func.upper() in text_upper:
                found_keywords.append(func)
                
        # Determine if suspicious based on sensitivity
        thresholds = {
            "low": 5,
            "medium": 3,
            "high": 2
        }
        threshold = thresholds.get(self.sensitivity, 3)
        
        suspicious = len(found_keywords) >= threshold
        
        # Calculate severity based on keyword count
        if len(found_keywords) >= 6:
            severity = 0.9
        elif len(found_keywords) >= 4:
            severity = 0.75
        elif len(found_keywords) >= 2:
            severity = 0.5
        else:
            severity = 0.0
            
        return {
            "count": len(found_keywords),
            "keywords": found_keywords,
            "suspicious": suspicious,
            "severity": severity if suspicious else 0.0
        }
        
    def sanitize(self, text: str) -> str:
        """
        Remove potentially dangerous SQL content.
        
        Note: This is a basic sanitization. For production use,
        proper parameterized queries should be used instead.
        """
        # Remove common SQL injection characters
        sanitized = re.sub(r"[;'\"\-\-#/*]", "", text)
        return sanitized
