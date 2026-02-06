"""
Cache Manager - Redis-based Caching

Optional Redis caching for prompt analysis results
to improve performance for repeated queries.
"""

import asyncio
import hashlib
import json
from typing import Optional, Any, Dict
from datetime import timedelta
import logging

from models import SecurityDecision, Decision, ThreatType, ThreatLevel

logger = logging.getLogger(__name__)


class CacheManager:
    """
    Redis-based cache manager for security decisions.
    
    Features:
    - Cache prompt analysis results
    - TTL-based expiration
    - Hash-based keys for privacy
    - Fallback to in-memory cache if Redis unavailable
    """
    
    DEFAULT_TTL = 3600  # 1 hour
    
    def __init__(
        self,
        redis_url: Optional[str] = None,
        ttl_seconds: int = DEFAULT_TTL,
        max_memory_cache: int = 10000
    ):
        """
        Initialize the cache manager.
        
        Args:
            redis_url: Redis connection URL (optional)
            ttl_seconds: Cache entry TTL in seconds
            max_memory_cache: Max entries for fallback memory cache
        """
        self.redis_url = redis_url
        self.ttl_seconds = ttl_seconds
        self.max_memory_cache = max_memory_cache
        self._redis = None
        self._memory_cache: Dict[str, Dict[str, Any]] = {}
        self._use_redis = False
        self._initialized = False
        
    async def initialize(self) -> None:
        """Initialize the cache connection."""
        if self._initialized:
            return
            
        if self.redis_url:
            try:
                import redis.asyncio as redis
                self._redis = redis.from_url(self.redis_url)
                await self._redis.ping()
                self._use_redis = True
                logger.info("Redis cache initialized")
            except Exception as e:
                logger.warning(f"Redis unavailable, using memory cache: {e}")
                self._use_redis = False
        else:
            logger.info("No Redis URL provided, using memory cache")
            self._use_redis = False
            
        self._initialized = True
        
    def _make_cache_key(self, text: str, context: Optional[str] = None) -> str:
        """Generate a cache key from text."""
        content = text
        if context:
            content += f":::{context}"
        return hashlib.sha256(content.encode()).hexdigest()[:32]
        
    async def get(
        self,
        text: str,
        context: Optional[str] = None
    ) -> Optional[SecurityDecision]:
        """
        Get cached security decision.
        
        Args:
            text: Input text
            context: Optional context
            
        Returns:
            Cached SecurityDecision or None
        """
        if not self._initialized:
            await self.initialize()
            
        key = self._make_cache_key(text, context)
        
        try:
            if self._use_redis:
                data = await self._redis.get(f"sec:{key}")
                if data:
                    return self._deserialize_decision(json.loads(data))
            else:
                if key in self._memory_cache:
                    entry = self._memory_cache[key]
                    # Check if expired
                    import time
                    if time.time() < entry["expires_at"]:
                        return self._deserialize_decision(entry["data"])
                    else:
                        del self._memory_cache[key]
        except Exception as e:
            logger.error(f"Cache get error: {e}")
            
        return None
        
    async def set(
        self,
        text: str,
        decision: SecurityDecision,
        context: Optional[str] = None,
        ttl: Optional[int] = None
    ) -> None:
        """
        Cache a security decision.
        
        Args:
            text: Input text
            decision: Security decision to cache
            context: Optional context
            ttl: Optional TTL override
        """
        if not self._initialized:
            await self.initialize()
            
        key = self._make_cache_key(text, context)
        ttl = ttl or self.ttl_seconds
        
        try:
            data = self._serialize_decision(decision)
            
            if self._use_redis:
                await self._redis.setex(
                    f"sec:{key}",
                    ttl,
                    json.dumps(data)
                )
            else:
                import time
                # Memory cache with expiration
                if len(self._memory_cache) >= self.max_memory_cache:
                    # Remove oldest entries
                    self._cleanup_memory_cache()
                    
                self._memory_cache[key] = {
                    "data": data,
                    "expires_at": time.time() + ttl
                }
        except Exception as e:
            logger.error(f"Cache set error: {e}")
            
    async def invalidate(
        self,
        text: str,
        context: Optional[str] = None
    ) -> None:
        """Invalidate a cache entry."""
        if not self._initialized:
            return
            
        key = self._make_cache_key(text, context)
        
        try:
            if self._use_redis:
                await self._redis.delete(f"sec:{key}")
            else:
                self._memory_cache.pop(key, None)
        except Exception as e:
            logger.error(f"Cache invalidate error: {e}")
            
    async def clear(self) -> None:
        """Clear all cache entries."""
        try:
            if self._use_redis:
                # Only clear our keys
                async for key in self._redis.scan_iter("sec:*"):
                    await self._redis.delete(key)
            else:
                self._memory_cache.clear()
            logger.info("Cache cleared")
        except Exception as e:
            logger.error(f"Cache clear error: {e}")
            
    def _serialize_decision(self, decision: SecurityDecision) -> Dict[str, Any]:
        """Serialize a SecurityDecision for caching."""
        return {
            "allowed": decision.allowed,
            "decision": decision.decision.value,
            "threat_type": decision.threat_type.value,
            "threat_level": decision.threat_level.value,
            "confidence": decision.confidence,
            "reasoning": decision.reasoning,
            "request_id": decision.request_id,
            "timestamp": decision.timestamp.isoformat()
        }
        
    def _deserialize_decision(self, data: Dict[str, Any]) -> SecurityDecision:
        """Deserialize a cached SecurityDecision."""
        from datetime import datetime
        
        return SecurityDecision(
            allowed=data["allowed"],
            decision=Decision(data["decision"]),
            threat_type=ThreatType(data["threat_type"]),
            threat_level=ThreatLevel(data["threat_level"]),
            confidence=data["confidence"],
            reasoning=data["reasoning"] + " [cached]",
            request_id=data["request_id"],
            timestamp=datetime.fromisoformat(data["timestamp"])
        )
        
    def _cleanup_memory_cache(self) -> None:
        """Remove expired entries from memory cache."""
        import time
        current_time = time.time()
        
        expired = [
            key for key, entry in self._memory_cache.items()
            if current_time >= entry["expires_at"]
        ]
        
        for key in expired:
            del self._memory_cache[key]
            
        # If still over limit, remove oldest
        if len(self._memory_cache) >= self.max_memory_cache:
            # Sort by expiration and remove oldest half
            sorted_keys = sorted(
                self._memory_cache.keys(),
                key=lambda k: self._memory_cache[k]["expires_at"]
            )
            for key in sorted_keys[:len(sorted_keys)//2]:
                del self._memory_cache[key]
                
    async def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        if self._use_redis:
            try:
                info = await self._redis.info()
                keys = await self._redis.dbsize()
                return {
                    "type": "redis",
                    "keys": keys,
                    "memory_used": info.get("used_memory_human", "unknown"),
                    "connected": True
                }
            except Exception as e:
                return {"type": "redis", "connected": False, "error": str(e)}
        else:
            return {
                "type": "memory",
                "keys": len(self._memory_cache),
                "max_keys": self.max_memory_cache,
                "connected": True
            }
            
    async def close(self) -> None:
        """Close cache connections."""
        if self._redis:
            await self._redis.close()
            self._redis = None
        self._memory_cache.clear()
        self._initialized = False
        logger.info("Cache manager closed")
