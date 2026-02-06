"""
Audit Logger - Security Event Logging

SQLite-based audit logging with async support for capturing
all security decisions and events.
"""

import asyncio
import aiosqlite
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
from pathlib import Path
import json
import logging

from models import AuditRecord, Decision, ThreatType, ThreatLevel

logger = logging.getLogger(__name__)


class AuditLogger:
    """
    Async SQLite-based audit logger.
    
    Features:
    - Structured audit records
    - Async write support
    - Query interface for analytics
    - Automatic cleanup of old records
    """
    
    def __init__(
        self,
        db_path: str = "./security_audit.db",
        retention_days: int = 90
    ):
        """
        Initialize the audit logger.
        
        Args:
            db_path: Path to SQLite database
            retention_days: Days to retain records
        """
        self.db_path = Path(db_path)
        self.retention_days = retention_days
        self._db: Optional[aiosqlite.Connection] = None
        self._initialized = False
        
    async def initialize(self) -> None:
        """Initialize the database and create tables."""
        if self._initialized:
            return
            
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self._db = await aiosqlite.connect(str(self.db_path))
        self._db.row_factory = aiosqlite.Row
        
        # Create audit table
        await self._db.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT UNIQUE NOT NULL,
                timestamp DATETIME NOT NULL,
                user_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                request_type TEXT NOT NULL,
                input_hash TEXT NOT NULL,
                decision TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                confidence REAL NOT NULL,
                reasoning TEXT,
                tier1_latency_ms REAL,
                tier2_latency_ms REAL,
                total_latency_ms REAL,
                blocked BOOLEAN NOT NULL,
                metadata TEXT
            )
        """)
        
        # Create indexes
        await self._db.execute("""
            CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_log(timestamp)
        """)
        await self._db.execute("""
            CREATE INDEX IF NOT EXISTS idx_user_id ON audit_log(user_id)
        """)
        await self._db.execute("""
            CREATE INDEX IF NOT EXISTS idx_blocked ON audit_log(blocked)
        """)
        await self._db.execute("""
            CREATE INDEX IF NOT EXISTS idx_threat_type ON audit_log(threat_type)
        """)
        
        # Create blocked attempts table (separate for quick access)
        await self._db.execute("""
            CREATE TABLE IF NOT EXISTS blocked_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT UNIQUE NOT NULL,
                timestamp DATETIME NOT NULL,
                user_id TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                confidence REAL NOT NULL,
                reasoning TEXT,
                FOREIGN KEY (request_id) REFERENCES audit_log(request_id)
            )
        """)
        
        await self._db.commit()
        self._initialized = True
        logger.info(f"Audit logger initialized at {self.db_path}")
        
    async def log(
        self,
        record: AuditRecord,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Log an audit record.
        
        Args:
            record: AuditRecord to log
            metadata: Optional additional metadata
        """
        if not self._initialized:
            await self.initialize()
            
        try:
            await self._db.execute("""
                INSERT INTO audit_log (
                    request_id, timestamp, user_id, session_id,
                    request_type, input_hash, decision, threat_type,
                    threat_level, confidence, reasoning, tier1_latency_ms,
                    tier2_latency_ms, total_latency_ms, blocked, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record.request_id,
                record.timestamp.isoformat(),
                record.user_id,
                record.session_id,
                record.request_type,
                record.input_hash,
                record.decision.value,
                record.threat_type.value,
                record.threat_level.value,
                record.confidence,
                record.reasoning,
                record.tier1_latency_ms,
                record.tier2_latency_ms,
                record.total_latency_ms,
                record.blocked,
                json.dumps(metadata) if metadata else None
            ))
            
            # If blocked, also add to blocked_attempts
            if record.blocked:
                await self._db.execute("""
                    INSERT INTO blocked_attempts (
                        request_id, timestamp, user_id, threat_type,
                        threat_level, confidence, reasoning
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    record.request_id,
                    record.timestamp.isoformat(),
                    record.user_id,
                    record.threat_type.value,
                    record.threat_level.value,
                    record.confidence,
                    record.reasoning
                ))
                
            await self._db.commit()
            
        except Exception as e:
            logger.error(f"Failed to log audit record: {e}")
            
    async def query(
        self,
        user_id: Optional[str] = None,
        session_id: Optional[str] = None,
        blocked_only: bool = False,
        threat_type: Optional[ThreatType] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Query audit records.
        
        Args:
            user_id: Filter by user
            session_id: Filter by session
            blocked_only: Only return blocked requests
            threat_type: Filter by threat type
            start_time: Start of time range
            end_time: End of time range
            limit: Maximum records to return
            
        Returns:
            List of matching audit records
        """
        if not self._initialized:
            await self.initialize()
            
        conditions = []
        params = []
        
        if user_id:
            conditions.append("user_id = ?")
            params.append(user_id)
            
        if session_id:
            conditions.append("session_id = ?")
            params.append(session_id)
            
        if blocked_only:
            conditions.append("blocked = 1")
            
        if threat_type:
            conditions.append("threat_type = ?")
            params.append(threat_type.value)
            
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(start_time.isoformat())
            
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(end_time.isoformat())
            
        where_clause = " AND ".join(conditions) if conditions else "1=1"
        params.append(limit)
        
        query = f"""
            SELECT * FROM audit_log
            WHERE {where_clause}
            ORDER BY timestamp DESC
            LIMIT ?
        """
        
        async with self._db.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]
            
    async def get_statistics(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Get audit statistics for a time period."""
        if not self._initialized:
            await self.initialize()
            
        start_time = start_time or datetime.utcnow() - timedelta(days=1)
        end_time = end_time or datetime.utcnow()
        
        # Total requests
        async with self._db.execute("""
            SELECT COUNT(*) as total FROM audit_log
            WHERE timestamp >= ? AND timestamp <= ?
        """, (start_time.isoformat(), end_time.isoformat())) as cursor:
            row = await cursor.fetchone()
            total = row['total']
            
        # Blocked requests
        async with self._db.execute("""
            SELECT COUNT(*) as blocked FROM audit_log
            WHERE timestamp >= ? AND timestamp <= ? AND blocked = 1
        """, (start_time.isoformat(), end_time.isoformat())) as cursor:
            row = await cursor.fetchone()
            blocked = row['blocked']
            
        # Threat type distribution
        async with self._db.execute("""
            SELECT threat_type, COUNT(*) as count FROM audit_log
            WHERE timestamp >= ? AND timestamp <= ? AND threat_type != 'none'
            GROUP BY threat_type
        """, (start_time.isoformat(), end_time.isoformat())) as cursor:
            rows = await cursor.fetchall()
            threat_distribution = {row['threat_type']: row['count'] for row in rows}
            
        # Average latency
        async with self._db.execute("""
            SELECT AVG(total_latency_ms) as avg_latency FROM audit_log
            WHERE timestamp >= ? AND timestamp <= ?
        """, (start_time.isoformat(), end_time.isoformat())) as cursor:
            row = await cursor.fetchone()
            avg_latency = row['avg_latency'] or 0
            
        return {
            "period": {
                "start": start_time.isoformat(),
                "end": end_time.isoformat()
            },
            "total_requests": total,
            "blocked_requests": blocked,
            "block_rate": blocked / max(1, total),
            "threat_distribution": threat_distribution,
            "average_latency_ms": round(avg_latency, 2)
        }
        
    async def cleanup_old_records(self) -> int:
        """Remove records older than retention period."""
        if not self._initialized:
            await self.initialize()
            
        cutoff = datetime.utcnow() - timedelta(days=self.retention_days)
        
        async with self._db.execute("""
            DELETE FROM audit_log WHERE timestamp < ?
        """, (cutoff.isoformat(),)) as cursor:
            deleted = cursor.rowcount
            
        async with self._db.execute("""
            DELETE FROM blocked_attempts WHERE timestamp < ?
        """, (cutoff.isoformat(),)):
            pass
            
        await self._db.commit()
        logger.info(f"Cleaned up {deleted} old audit records")
        return deleted
        
    async def close(self) -> None:
        """Close the database connection."""
        if self._db:
            await self._db.close()
            self._db = None
            self._initialized = False
            logger.info("Audit logger closed")
