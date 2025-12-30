"""Configuration management for the PCAP analyzer."""

import os
import yaml
from pathlib import Path
from typing import Any, Dict
from dotenv import load_dotenv


class Config:
    """Configuration manager that loads settings from YAML and environment variables."""

    def __init__(self, config_path: str = None):
        """
        Initialize configuration.

        Args:
            config_path: Path to config.yaml file. If None, uses default location.
        """
        # Load environment variables from .env file
        load_dotenv()

        # Determine config file path
        if config_path is None:
            # Default to config/config.yaml in project root
            project_root = Path(__file__).parent.parent.parent
            config_path = project_root / "config" / "config.yaml"

        self.config_path = Path(config_path)
        self._config = self._load_config()

    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        try:
            with open(self.config_path, 'r') as f:
                config = yaml.safe_load(f)
            return config or {}
        except FileNotFoundError:
            print(f"Warning: Config file not found at {self.config_path}. Using defaults.")
            return self._get_default_config()
        except yaml.YAMLError as e:
            print(f"Error parsing config file: {e}. Using defaults.")
            return self._get_default_config()

    def _get_default_config(self) -> Dict[str, Any]:
        """Return default configuration if config file is not available."""
        return {
            'app': {'name': 'PCAP Threat Analyzer', 'version': '2.0.0', 'debug': False},
            'analysis': {
                'protocols': ['dhcp', 'http', 'dns'],
                'suspicious_tlds': ['.top', '.tk', '.ml', '.ga', '.cf'],
                'multi_threading': True,
                'max_workers': 4
            },
            'threat_intel': {
                'enabled': True,
                'cache': {'enabled': True, 'ttl': 3600},
                'providers': {
                    'abuseipdb': {'enabled': True, 'api_key_env': 'ABUSEIPDB_API_KEY'}
                }
            },
            'output': {
                'formats': ['console', 'json'],
                'report_dir': './reports',
                'logging': {'level': 'INFO', 'log_dir': './logs'}
            }
        }

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.

        Args:
            key: Configuration key in dot notation (e.g., 'threat_intel.enabled')
            default: Default value if key is not found

        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self._config

        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default

        return value

    def get_env(self, key: str, default: str = None) -> str:
        """
        Get an environment variable.

        Args:
            key: Environment variable name
            default: Default value if not found

        Returns:
            Environment variable value or default
        """
        return os.getenv(key, default)

    def get_api_key(self, provider: str) -> str:
        """
        Get API key for a threat intelligence provider.

        Args:
            provider: Provider name (e.g., 'abuseipdb')

        Returns:
            API key from environment variable

        Raises:
            ValueError: If API key is not configured
        """
        provider_config = self.get(f'threat_intel.providers.{provider}')
        if not provider_config:
            raise ValueError(f"Provider '{provider}' not configured")

        if not provider_config.get('enabled', False):
            raise ValueError(f"Provider '{provider}' is disabled")

        env_key = provider_config.get('api_key_env')
        if not env_key:
            raise ValueError(f"No API key environment variable configured for '{provider}'")

        api_key = self.get_env(env_key)
        if not api_key:
            raise ValueError(
                f"API key not found in environment variable '{env_key}'. "
                f"Please set it in your .env file."
            )

        return api_key

    @property
    def app_name(self) -> str:
        """Get application name."""
        return self.get('app.name', 'PCAP Threat Analyzer')

    @property
    def app_version(self) -> str:
        """Get application version."""
        return self.get('app.version', '2.0.0')

    @property
    def debug_mode(self) -> bool:
        """Check if debug mode is enabled."""
        return self.get('app.debug', False)

    @property
    def suspicious_tlds(self) -> list:
        """Get list of suspicious TLDs."""
        return self.get('analysis.suspicious_tlds', ['.top'])

    @property
    def report_dir(self) -> Path:
        """Get report directory path."""
        report_dir = self.get('output.report_dir', './reports')
        path = Path(report_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def log_dir(self) -> Path:
        """Get log directory path."""
        log_dir = self.get('output.logging.log_dir', './logs')
        path = Path(log_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def __repr__(self) -> str:
        """String representation of configuration."""
        return f"Config(config_path='{self.config_path}')"


# Global configuration instance
_config_instance = None


def get_config(config_path: str = None) -> Config:
    """
    Get the global configuration instance.

    Args:
        config_path: Path to config file (only used on first call)

    Returns:
        Config instance
    """
    global _config_instance
    if _config_instance is None:
        _config_instance = Config(config_path)
    return _config_instance
