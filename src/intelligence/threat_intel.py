"""Threat intelligence integration module."""

import requests
import time
from typing import Dict, Any, Optional
from functools import lru_cache

from src.core.config import get_config
from src.utils.logger import get_logger
from src.utils.validators import sanitize_ip

logger = get_logger(__name__)


class ThreatIntelligenceError(Exception):
    """Custom exception for threat intelligence errors."""
    pass


class IPReputation:
    """Represents IP reputation data from threat intelligence sources."""

    def __init__(self, ip: str):
        """
        Initialize IP reputation.

        Args:
            ip: IP address
        """
        self.ip = ip
        self.status = "Unknown"
        self.score = 0
        self.reports = 0
        self.country = "Unknown"
        self.isp = "Unknown"
        self.domain = "Unknown"
        self.last_reported = None
        self.raw_data = {}

    def get_threat_level(self) -> str:
        """
        Determine threat level based on score and reports.

        Returns:
            Threat level string
        """
        config = get_config()
        high_score = config.get('detection.abuse_thresholds.highly_malicious', 50)
        medium_score = config.get('detection.abuse_thresholds.potentially_malicious', 15)
        high_reports = config.get('detection.abuse_thresholds.report_count_high', 10)
        medium_reports = config.get('detection.abuse_thresholds.report_count_medium', 5)

        if self.score > high_score:
            if self.reports > high_reports:
                return "Highly Malicious"
            else:
                return "Slightly Suspected"
        elif self.score > medium_score:
            if self.reports > medium_reports:
                return "Potentially Malicious"
            else:
                return "Previously Infected"
        else:
            return "Safe"

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            'ip': self.ip,
            'status': self.status,
            'threat_level': self.get_threat_level(),
            'abuse_score': self.score,
            'total_reports': self.reports,
            'country': self.country,
            'isp': self.isp,
            'domain': self.domain,
            'last_reported': self.last_reported,
        }


class AbuseIPDBChecker:
    """Checker for AbuseIPDB threat intelligence."""

    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self):
        """Initialize AbuseIPDB checker."""
        self.config = get_config()
        self.api_key = None
        self._initialize()

    def _initialize(self):
        """Initialize API key and settings."""
        try:
            self.api_key = self.config.get_api_key('abuseipdb')
            logger.info("AbuseIPDB checker initialized successfully")
        except ValueError as e:
            logger.warning(f"AbuseIPDB not configured: {e}")
            raise ThreatIntelligenceError(str(e))

    @lru_cache(maxsize=1000)
    def check_ip(self, ip: str, max_age_days: int = None) -> IPReputation:
        """
        Check IP reputation with AbuseIPDB.

        Args:
            ip: IP address to check
            max_age_days: Maximum age of reports to include

        Returns:
            IPReputation object

        Raises:
            ThreatIntelligenceError: If API call fails
        """
        # Sanitize IP
        try:
            ip = sanitize_ip(ip)
        except Exception as e:
            logger.error(f"Invalid IP address: {e}")
            raise ThreatIntelligenceError(f"Invalid IP: {e}")

        if max_age_days is None:
            max_age_days = self.config.get('threat_intel.providers.abuseipdb.max_age_days', 90)

        reputation = IPReputation(ip)

        headers = {
            "Accept": "application/json",
            "Key": self.api_key
        }

        params = {
            "ipAddress": ip,
            "maxAgeInDays": max_age_days
        }

        try:
            logger.debug(f"Checking IP {ip} with AbuseIPDB...")

            # Add rate limiting delay
            time.sleep(0.1)  # Basic rate limiting

            response = requests.get(
                self.API_URL,
                headers=headers,
                params=params,
                timeout=self.config.get('security.api_timeout', 10)
            )

            if response.status_code == 200:
                data = response.json().get('data', {})

                reputation.ip = data.get('ipAddress', ip)
                reputation.score = data.get('abuseConfidenceScore', 0)
                reputation.reports = data.get('totalReports', 0)
                reputation.country = data.get('countryCode', 'Unknown')
                reputation.isp = data.get('isp', 'Unknown')
                reputation.domain = data.get('domain', 'Unknown')
                reputation.last_reported = data.get('lastReportedAt')
                reputation.status = reputation.get_threat_level()
                reputation.raw_data = data

                logger.info(f"IP {ip}: Score={reputation.score}, Reports={reputation.reports}, Status={reputation.status}")

            elif response.status_code == 429:
                logger.warning("AbuseIPDB rate limit exceeded")
                reputation.status = "Rate Limited"
            elif response.status_code == 401:
                logger.error("AbuseIPDB API authentication failed")
                raise ThreatIntelligenceError("Invalid API key")
            else:
                logger.error(f"AbuseIPDB API error: {response.status_code} - {response.text}")
                reputation.status = "API Error"

        except requests.exceptions.Timeout:
            logger.error(f"Timeout checking IP {ip}")
            reputation.status = "Timeout"
        except requests.exceptions.RequestException as e:
            logger.error(f"Request error checking IP {ip}: {e}")
            reputation.status = "Error"
        except Exception as e:
            logger.error(f"Unexpected error checking IP {ip}: {e}")
            reputation.status = "Error"

        return reputation


class ThreatIntelligenceManager:
    """Manager for all threat intelligence sources."""

    def __init__(self):
        """Initialize threat intelligence manager."""
        self.config = get_config()
        self.providers = {}
        self._initialize_providers()

    def _initialize_providers(self):
        """Initialize configured threat intelligence providers."""
        # Initialize AbuseIPDB if enabled
        if self.config.get('threat_intel.providers.abuseipdb.enabled', True):
            try:
                self.providers['abuseipdb'] = AbuseIPDBChecker()
                logger.info("AbuseIPDB provider initialized")
            except ThreatIntelligenceError as e:
                logger.warning(f"Could not initialize AbuseIPDB: {e}")

        # Future: Initialize other providers (VirusTotal, OTX, etc.)
        # if self.config.get('threat_intel.providers.virustotal.enabled', False):
        #     self.providers['virustotal'] = VirusTotalChecker()

    def check_ip(self, ip: str, provider: str = 'abuseipdb') -> Optional[IPReputation]:
        """
        Check IP reputation using specified provider.

        Args:
            ip: IP address to check
            provider: Provider name (default: 'abuseipdb')

        Returns:
            IPReputation object or None if provider not available
        """
        if not self.config.get('threat_intel.enabled', True):
            logger.info("Threat intelligence is disabled")
            return None

        if provider not in self.providers:
            logger.warning(f"Provider '{provider}' not available")
            return None

        try:
            return self.providers[provider].check_ip(ip)
        except Exception as e:
            logger.error(f"Error checking IP with {provider}: {e}")
            return None

    def check_ips_batch(self, ips: list, provider: str = 'abuseipdb') -> Dict[str, IPReputation]:
        """
        Check multiple IPs.

        Args:
            ips: List of IP addresses
            provider: Provider name

        Returns:
            Dictionary mapping IP to IPReputation
        """
        results = {}
        for ip in ips:
            try:
                reputation = self.check_ip(ip, provider)
                if reputation:
                    results[ip] = reputation
            except Exception as e:
                logger.error(f"Error checking IP {ip}: {e}")
                continue

        return results

    def get_available_providers(self) -> list:
        """
        Get list of available providers.

        Returns:
            List of provider names
        """
        return list(self.providers.keys())

    def is_enabled(self) -> bool:
        """Check if threat intelligence is enabled."""
        return self.config.get('threat_intel.enabled', True) and len(self.providers) > 0
