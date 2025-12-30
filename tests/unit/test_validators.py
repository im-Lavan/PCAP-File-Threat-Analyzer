"""Tests for validation utilities."""

import pytest
import sys
from pathlib import Path

# Add src to path
src_path = Path(__file__).parent.parent.parent / "src"
sys.path.insert(0, str(src_path))

from src.utils.validators import (
    ValidationError,
    sanitize_domain,
    sanitize_ip,
    sanitize_user_input
)


def test_sanitize_domain_valid():
    """Test sanitizing valid domain."""
    domain = sanitize_domain("example.com")
    assert domain == "example.com"


def test_sanitize_domain_uppercase():
    """Test domain converted to lowercase."""
    domain = sanitize_domain("EXAMPLE.COM")
    assert domain == "example.com"


def test_sanitize_domain_invalid():
    """Test invalid domain raises error."""
    with pytest.raises(ValidationError):
        sanitize_domain("not a domain")


def test_sanitize_ip_valid():
    """Test sanitizing valid IP."""
    ip = sanitize_ip("192.168.1.1")
    assert ip == "192.168.1.1"


def test_sanitize_ip_invalid():
    """Test invalid IP raises error."""
    with pytest.raises(ValidationError):
        sanitize_ip("999.999.999.999")


def test_sanitize_user_input():
    """Test user input sanitization."""
    safe_input = sanitize_user_input("  test input  ")
    assert safe_input == "test input"


def test_sanitize_user_input_suspicious():
    """Test suspicious input raises error."""
    with pytest.raises(ValidationError):
        sanitize_user_input("<script>alert('xss')</script>")


def test_sanitize_user_input_too_long():
    """Test overly long input raises error."""
    with pytest.raises(ValidationError):
        sanitize_user_input("a" * 2000, max_length=100)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
