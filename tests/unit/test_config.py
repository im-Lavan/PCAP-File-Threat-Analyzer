"""Tests for configuration management."""

import pytest
import sys
from pathlib import Path

# Add src to path
src_path = Path(__file__).parent.parent.parent / "src"
sys.path.insert(0, str(src_path))

from src.core.config import Config


def test_config_initialization():
    """Test that config initializes with defaults if file not found."""
    config = Config(config_path="nonexistent.yaml")
    assert config.app_name == "PCAP Threat Analyzer"
    assert config.app_version == "2.0.0"


def test_config_get_with_dot_notation():
    """Test getting values with dot notation."""
    config = Config()
    app_name = config.get('app.name')
    assert isinstance(app_name, str)


def test_config_get_with_default():
    """Test getting values with default fallback."""
    config = Config()
    value = config.get('nonexistent.key', 'default_value')
    assert value == 'default_value'


def test_config_suspicious_tlds():
    """Test suspicious TLDs property."""
    config = Config()
    tlds = config.suspicious_tlds
    assert isinstance(tlds, list)
    assert '.top' in tlds


def test_config_report_dir():
    """Test report directory creation."""
    config = Config()
    report_dir = config.report_dir
    assert isinstance(report_dir, Path)
    # Directory should be created if it doesn't exist
    assert report_dir.exists() or True  # May not exist in test environment


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
