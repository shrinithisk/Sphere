import logging
import io
import uuid
import pytest
from app.logging_config import scrub_secrets, SecretScrubbingFormatter, SecretScrubbingFilter


def test_scrub_github_classic_pat():
    fake_pat = f"ghp_{uuid.uuid4().hex}{uuid.uuid4().hex[:4]}"
    raw_message = f"Connecting to repository using {fake_pat} for authentication."
    scrubbed = scrub_secrets(raw_message)
    assert fake_pat not in scrubbed
    assert "ghp_[REDACTED_PAT]" in scrubbed


def test_scrub_github_fine_grained_pat():
    fake_pat = f"github_pat_{uuid.uuid4().hex}_{uuid.uuid4().hex[:10]}"
    raw_message = f"Pushing branch with token: {fake_pat}"
    scrubbed = scrub_secrets(raw_message)
    assert fake_pat not in scrubbed
    assert "github_pat_[REDACTED_PAT]" in scrubbed


def test_scrub_bearer_jwt():
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
    sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    fake_jwt = f"{header}.{payload}.{sig}"
    raw_message = f"Authorization: Bearer {fake_jwt}"
    scrubbed = scrub_secrets(raw_message)
    assert fake_jwt not in scrubbed
    assert "Bearer [REDACTED_JWT]" in scrubbed


def test_scrub_aws_key():
    fake_aws = f"AKIA{'B' * 16}"
    raw_message = f"Failed to upload to S3 using key {fake_aws}"
    scrubbed = scrub_secrets(raw_message)
    assert fake_aws not in scrubbed
    assert "AKIA[REDACTED_AWS_KEY]" in scrubbed


def test_scrub_groq_key():
    fake_groq = f"gsk_{uuid.uuid4().hex}{uuid.uuid4().hex[:8]}"
    raw_message = f"Calling Groq LLM with api_key: {fake_groq}"
    scrubbed = scrub_secrets(raw_message)
    assert fake_groq not in scrubbed
    assert "gsk_[REDACTED_GROQ_KEY]" in scrubbed


def test_scrub_key_value_passwords():
    raw_message = "User auth payload: password=SuperSecretPassword123! and token='secret_token_value_abc'"
    scrubbed = scrub_secrets(raw_message)
    assert "SuperSecretPassword123!" not in scrubbed
    assert "secret_token_value_abc" not in scrubbed
    assert "password=[REDACTED]" in scrubbed


def test_logging_handler_scrubbing_integration():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    formatter = SecretScrubbingFormatter(fmt="%(message)s")
    handler.setFormatter(formatter)
    handler.addFilter(SecretScrubbingFilter())

    logger = logging.getLogger("test_scrubbing_logger")
    logger.setLevel(logging.INFO)
    logger.handlers = [handler]
    logger.propagate = False

    fake_pat = f"ghp_{uuid.uuid4().hex}{uuid.uuid4().hex[:5]}"
    logger.info("Executing Git operation with token %s", fake_pat)

    output = stream.getvalue()
    assert fake_pat not in output
    assert "ghp_[REDACTED_PAT]" in output
