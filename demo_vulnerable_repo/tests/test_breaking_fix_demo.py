import pytest
from breaking_fix_demo import format_user_greeting, parse_payload_data


def test_format_user_greeting():
    assert format_user_greeting("  alice  ") == "Hello, alice!"
    assert format_user_greeting("") == "Hello, Guest!"


def test_parse_payload_data():
    assert parse_payload_data('{"status": "ok"}') == {"status": "ok"}
    assert parse_payload_data("") == {}
