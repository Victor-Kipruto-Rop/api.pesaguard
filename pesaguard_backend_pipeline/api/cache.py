#
# Redis Cache Layer for Frequent Lookups
# Provides distributed caching for repeated static or semi-static queries
# such as configuration settings, workspace permissions, or frequent
# PesaGuard lookup cache checks.
#
# Cache keys follow the pattern: pesaguard:{tenant_id}:{category}:{key}
# This ensures tenant isolation and prevents key collisions.
#
import os
import json
import logging
from typing import Any, Dict, Optional, Tuple

from redis import Redis
from redis.exceptions import RedisError, ConnectionError as RedisConnectionError

from environment import required_env, runtime_environment

logger = logging.getLogger("pesaguard.cache")

#
# Redis connection configuration
#
REDIS_URL = os.getenv("REDIS_URL", "").strip()

if not REDIS_URL:
    # Attempt to construct Redis URL from individual components
    redis_host = os.getenv("REDIS_HOST", "localhost")
    redis_port = int(os.getenv("REDIS_PORT", 6379))
    redis_db = int(os.getenv("REDIS_DB", 0))
    redis_password = os.getenv("REDIS_PASSWORD", None)
    if redis_password:
        REDIS_URL = f"redis:{redis_password}@{redis_host}:{redis_port}/{redis_db}"
    else:
        REDIS_URL = f"redis://{redis_host}:{redis_port}/{redis_db}"

#
# Singleton Redis client
redis_client: Optional[Redis] = None


def get_redis() -> Redis:
    """Get or create the Redis client singleton."""
    global redis_client
    if redis_client is None:
        try:
            redis_client = Redis.from_url(REDIS_URL, decode_responses=True)
            # Test connection
            redis_client.ping()
            logger.info("Redis cache client connected successfully")
        except (RedisConnectionError, RedisError) as e:
            logger.warning("Failed to connect to Redis cache: %s", e)
            redis_client = Redis(decode_responses=True)  # Fallback dummy client
    return redis_client


def is_cache_available() -> bool:
    """Check if Redis cache is available and responsive."""
    try:
        r = get_redis()
        r.ping()
        return True
    except Exception:
        return False


#
# Cache key pattern: pesaguard:{tenant_id}:{category}:{key}
#
CACHE_TENANT_PREFIX = "pesaguard"


def _make_cache_key(tenant_id: Optional[str], category: str, key: str) -> str:
    """Generate a tenant-isolated cache key."""
    if tenant_id:
        return f"{CACHE_TENANT_PREFIX}:{tenant_id}:{category}:{key}"
    return f"{CACHE_TENANT_PREFIX}:global:{category}:{key}"


#
# Configuration Cache - cache tenant settings lookups
#


def cache_tenant_setting(tenant_id: str, key: str, value: Any, ttl: int = 300) -> None:
    """Cache a tenant setting with TTL in seconds (default: 300s = 5min).

    Args:
        tenant_id: The tenant identifier
        key: The setting key
        value: The setting value (will be JSON-serialized)
        ttl: Time-to-live in seconds (default: 5 minutes)
    """
    try:
        r = get_redis()
        cache_key = _make_cache_key(tenant_id, "setting", key)
        r.setex(cache_key, ttl, json.dumps(value, default=str))
        logger.debug("Cached tenant setting: %s:%s", tenant_id, key)
    except Exception as e:
        logger.debug("Failed to cache tenant setting: %s", e)


def get_cached_tenant_setting(tenant_id: str, key: str, default: Any = None) -> Any:
    """Retrieve a cached tenant setting.

    Args:
        tenant_id: The tenant identifier
        key: The setting key
        default: Default value if not found

    Returns:
        The cached value or default
    """
    try:
        r = get_redis()
        cache_key = _make_cache_key(tenant_id, "setting", key)
        value = r.get(cache_key)
        if value is not None:
            return json.loads(value)
        return default
    except Exception as e:
        logger.debug("Failed to retrieve cached tenant setting: %s", e)
        return default


#
# Permission Cache - cache workspace/permission lookups
#


def cache_permission(tenant_id: str, permission: str, value: Any, ttl: int = 300) -> None:
    """Cache a permission check result.

    Args:
        tenant_id: The tenant identifier
        permission: The permission name/key
        value: The permission value (boolean, role, etc.)
        ttl: Time-to-live in seconds (default: 300s = 5min)
    """
    try:
        r = get_redis()
        cache_key = _make_cache_key(tenant_id, "permission", permission)
        r.setex(cache_key, ttl, json.dumps(value, default=str))
        logger.debug("Cached permission: %s:%s", tenant_id, permission)
    except Exception as e:
        logger.debug("Failed to cache permission: %s", e)


def get_cached_permission(tenant_id: str, permission: str, default: Any = None) -> Any:
    """Retrieve a cached permission check result.

    Args:
        tenant_id: The tenant identifier
        permission: The permission name/key
        default: Default value if not found

    Returns:
        The cached value or default
    """
    try:
        r = get_redis()
        cache_key = _make_cache_key(tenant_id, "permission", permission)
        value = r.get(cache_key)
        if value is not None:
            return json.loads(value)
        return default
    except Exception as e:
        logger.debug("Failed to retrieve cached permission: %s", e)
        return default
