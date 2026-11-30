import os
import time
import shutil
import asyncio
from typing import Dict, List, Optional
from fastapi import HTTPException

# Configuration via environment variables with safe production defaults
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "2"))
SCAN_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

SCAN_RATE_LIMIT_MAX = int(os.environ.get("SCAN_RATE_LIMIT_MAX", "5"))
SCAN_RATE_LIMIT_WINDOW = int(os.environ.get("SCAN_RATE_LIMIT_WINDOW", "600"))  # 10 minutes

CHAT_RATE_LIMIT_MAX = int(os.environ.get("CHAT_RATE_LIMIT_MAX", "20"))
CHAT_RATE_LIMIT_WINDOW = int(os.environ.get("CHAT_RATE_LIMIT_WINDOW", "600"))  # 10 minutes

LOGIN_RATE_LIMIT_MAX = int(os.environ.get("LOGIN_RATE_LIMIT_MAX", "5"))
LOGIN_RATE_LIMIT_WINDOW = int(os.environ.get("LOGIN_RATE_LIMIT_WINDOW", "60"))  # 1 minute

MAX_REPO_SIZE_BYTES = int(os.environ.get("MAX_REPO_SIZE_BYTES", str(100 * 1024 * 1024)))  # 100 MB
MAX_UPLOAD_SIZE_BYTES = int(os.environ.get("MAX_UPLOAD_SIZE_BYTES", str(25 * 1024 * 1024)))  # 25 MB

# In-memory sliding window trackers
_user_scan_timestamps: Dict[int, List[float]] = {}
_user_chat_timestamps: Dict[int, List[float]] = {}
_login_attempt_timestamps: Dict[str, List[float]] = {}


def reset_rate_limiters():
    """Testing helper to clear rate limit states."""
    global _user_scan_timestamps, _user_chat_timestamps, _login_attempt_timestamps
    _user_scan_timestamps.clear()
    _user_chat_timestamps.clear()
    _login_attempt_timestamps.clear()


def check_scan_rate_limit(user_id: int):
    """
    Enforces per-user scan rate limit (default: 5 scans per 10 minutes).
    Returns 429 Too Many Requests if exceeded.
    """
    now = time.time()
    timestamps = _user_scan_timestamps.get(user_id, [])
    # Retain only timestamps within the sliding window
    timestamps = [t for t in timestamps if now - t < SCAN_RATE_LIMIT_WINDOW]
    if len(timestamps) >= SCAN_RATE_LIMIT_MAX:
        retry_after = max(1, int(SCAN_RATE_LIMIT_WINDOW - (now - timestamps[0])))
        raise HTTPException(
            status_code=429,
            detail=f"Scan rate limit exceeded (maximum {SCAN_RATE_LIMIT_MAX} scans per {SCAN_RATE_LIMIT_WINDOW // 60} minutes). Please wait {retry_after}s before scanning again.",
            headers={"Retry-After": str(retry_after)}
        )
    timestamps.append(now)
    _user_scan_timestamps[user_id] = timestamps


def check_chat_rate_limit(user_id: int):
    """
    Enforces per-user chat rate limit to prevent LLM API cost overruns (default: 20 queries per 10 minutes).
    Returns 429 Too Many Requests if exceeded.
    """
    now = time.time()
    timestamps = _user_chat_timestamps.get(user_id, [])
    timestamps = [t for t in timestamps if now - t < CHAT_RATE_LIMIT_WINDOW]
    if len(timestamps) >= CHAT_RATE_LIMIT_MAX:
        retry_after = max(1, int(CHAT_RATE_LIMIT_WINDOW - (now - timestamps[0])))
        raise HTTPException(
            status_code=429,
            detail=f"Chat rate limit exceeded (maximum {CHAT_RATE_LIMIT_MAX} messages per {CHAT_RATE_LIMIT_WINDOW // 60} minutes). Please wait {retry_after}s.",
            headers={"Retry-After": str(retry_after)}
        )
    timestamps.append(now)
    _user_chat_timestamps[user_id] = timestamps


def check_login_rate_limit(identifier: str):
    """
    Enforces brute-force login rate limiting (default: 5 attempts per 60 seconds per IP/username).
    Returns 429 Too Many Requests if exceeded.
    """
    now = time.time()
    timestamps = _login_attempt_timestamps.get(identifier, [])
    timestamps = [t for t in timestamps if now - t < LOGIN_RATE_LIMIT_WINDOW]
    if len(timestamps) >= LOGIN_RATE_LIMIT_MAX:
        retry_after = max(1, int(LOGIN_RATE_LIMIT_WINDOW - (now - timestamps[0])))
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Please wait 1 minute before trying again.",
            headers={"Retry-After": str(retry_after)}
        )
    timestamps.append(now)
    _login_attempt_timestamps[identifier] = timestamps


def check_directory_size(path: str, max_bytes: int = MAX_REPO_SIZE_BYTES) -> int:
    """
    Calculates total disk usage of an uncompressed directory.
    Aborts immediately if size exceeds max_bytes (default 100MB) to protect disk & memory.
    """
    total = 0
    for root, dirs, files in os.walk(path):
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                total += os.path.getsize(fp)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Repository size ({total // (1024 * 1024)}MB) exceeds maximum limit of {max_bytes // (1024 * 1024)}MB."
                    )
    return total


def cleanup_temp_clones_dir(clones_dir: str):
    """
    Removes any orphaned clone directories on server startup or shutdown.
    Guarantees ephemeral disk hygiene on Render instance restarts.
    """
    if not os.path.exists(clones_dir):
        return
    for item in os.listdir(clones_dir):
        item_path = os.path.join(clones_dir, item)
        try:
            if os.path.isdir(item_path):
                shutil.rmtree(item_path, ignore_errors=True)
            elif os.path.isfile(item_path):
                os.remove(item_path)
        except Exception as e:
            print(f"Warning: Failed to clean up temp clone item {item_path}: {e}")
