import logging
import re
import sys
from typing import List, Tuple

# Compiled regex patterns for redaction
REDACTION_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # GitHub Personal Access Tokens (classic & fine-grained)
    (re.compile(r"ghp_[a-zA-Z0-9]{20,}", re.IGNORECASE), "ghp_[REDACTED_PAT]"),
    (re.compile(r"github_pat_[a-zA-Z0-9_]{30,}", re.IGNORECASE), "github_pat_[REDACTED_PAT]"),
    
    # Bearer authorization tokens & standalone JWTs
    (re.compile(r"Bearer\s+eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.]+", re.IGNORECASE), "Bearer [REDACTED_JWT]"),
    (re.compile(r"eyJ[A-Za-z0-9\-_]{15,}\.eyJ[A-Za-z0-9\-_]{15,}\.[A-Za-z0-9\-_.]+", re.IGNORECASE), "[REDACTED_JWT]"),
    
    # AWS Access Keys
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA[REDACTED_AWS_KEY]"),
    
    # Google AI / Gemini API Keys
    (re.compile(r"AIzaSy[a-zA-Z0-9_-]{33}"), "AIzaSy[REDACTED_GOOGLE_KEY]"),
    
    # Groq API Keys
    (re.compile(r"gsk_[a-zA-Z0-9]{30,}", re.IGNORECASE), "gsk_[REDACTED_GROQ_KEY]"),
    
    # Key-value secret patterns: password=..., token: ..., secret=... (excludes already redacted tokens)
    (re.compile(r"(?i)\b(password|secret|token|apikey|api_key|access_token|private_key)\b\s*[:=]\s*['\"]?(?!\[REDACTED|ghp_\[REDACTED|github_pat_\[REDACTED|AKIA\[REDACTED|AIzaSy\[REDACTED|gsk_\[REDACTED)([^\s'\"]{6,})['\"]?"), r"\1=[REDACTED]"),
]


def scrub_secrets(text: str) -> str:
    """
    Scrubs credentials, PATs, JWTs, AWS/AI API keys, and sensitive key-values from log messages.
    """
    if not isinstance(text, str):
        text = str(text)
    scrubbed = text
    for pattern, replacement in REDACTION_PATTERNS:
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed


class SecretScrubbingFilter(logging.Filter):
    """
    Logging filter that sanitizes log records before output.
    """
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_secrets(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: scrub_secrets(v) if isinstance(v, str) else v for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(scrub_secrets(a) if isinstance(a, str) else a for a in record.args)
        return True


class SecretScrubbingFormatter(logging.Formatter):
    """
    Logging formatter that applies secret scrubbing and outputs structured log format.
    """
    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return scrub_secrets(formatted)


def setup_logging(log_level: int = logging.INFO):
    """
    Initializes root logger and uvicorn loggers with SecretScrubbingFilter and Formatter.
    """
    formatter = SecretScrubbingFormatter(
        fmt="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(SecretScrubbingFilter())

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    
    # Avoid duplicate handlers if setup_logging is called multiple times
    if not any(isinstance(f, SecretScrubbingFilter) for h in root_logger.handlers for f in h.filters):
        root_logger.handlers = [handler]
        
    # Also attach to uvicorn loggers
    for uvicorn_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        u_log = logging.getLogger(uvicorn_name)
        u_log.addFilter(SecretScrubbingFilter())
