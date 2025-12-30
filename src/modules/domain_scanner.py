"""Suspicious domain scanning module."""

import re
import socket
from pathlib import Path
from typing import List, Dict, Any, Set

from src.core.config import get_config
from src.utils.logger import get_logger

logger = get_logger(__name__)


class SuspiciousDomain:
    """Represents a suspicious domain with analysis results."""

    def __init__(self, domain: str):
        """
        Initialize suspicious domain.

        Args:
            domain: Domain name
        """
        self.domain = domain
        self.ip_address: str = "Unknown"
        self.characteristics: List[str] = []
        self.threat_data: Dict[str, Any] = {}
        self.resolved = False

    def analyze_characteristics(self) -> List[str]:
        """
        Analyze domain for suspicious characteristics.

        Returns:
            List of suspicious characteristics found
        """
        config = get_config()
        characteristics = []
        suspicious_tlds = config.suspicious_tlds

        # Check TLD
        for tld in suspicious_tlds:
            if self.domain.endswith(tld):
                characteristics.append(f"Uses {tld} TLD which is known for abuse")
                break

        # Check subdomain length
        subdomain = self.domain.split('.')[0]
        if len(subdomain) > 15:
            characteristics.append("Unusually long subdomain")

        # Check for long numeric sequences
        if re.search(r'[0-9]{4,}', self.domain):
            characteristics.append("Contains lengthy numeric sequence")

        # Check for long random-looking strings
        if re.search(r'[a-zA-Z0-9]{10,}', subdomain):
            characteristics.append("Contains long random-looking string")

        # Check for algorithmically generated patterns
        if re.match(r'^[a-z0-9]{8,}$', subdomain):
            characteristics.append("Likely algorithmically generated domain name")

        # Check for excessive hyphens
        if subdomain.count('-') > 3:
            characteristics.append("Excessive hyphens in domain name")

        # Check for uncommon characters
        if re.search(r'[^a-zA-Z0-9\-\.]', self.domain):
            characteristics.append("Contains uncommon characters")

        self.characteristics = characteristics
        return characteristics

    def resolve_ip(self) -> str:
        """
        Resolve domain to IP address.

        Returns:
            IP address or "Unknown" if resolution fails
        """
        try:
            ip = socket.gethostbyname(self.domain)
            self.ip_address = ip
            self.resolved = True
            logger.info(f"Resolved {self.domain} to {ip}")
            return ip
        except socket.gaierror as e:
            logger.warning(f"Could not resolve {self.domain}: {e}")
            self.ip_address = "Unresolvable"
            return "Unresolvable"

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            'domain': self.domain,
            'ip_address': self.ip_address,
            'resolved': self.resolved,
            'characteristics': self.characteristics,
            'threat_data': self.threat_data,
        }

    def __str__(self) -> str:
        """String representation."""
        return f"{self.domain} ({self.ip_address}) - {len(self.characteristics)} suspicious traits"


class DomainScanner:
    """Scanner for suspicious domains in PCAP files."""

    def __init__(self, file_path: Path):
        """
        Initialize domain scanner.

        Args:
            file_path: Path to PCAP file
        """
        self.file_path = file_path
        self.domains: List[SuspiciousDomain] = []
        self.config = get_config()

    def scan(self) -> List[SuspiciousDomain]:
        """
        Scan PCAP file for suspicious domains.

        Returns:
            List of SuspiciousDomain objects
        """
        logger.info(f"Starting domain scan on {self.file_path}")

        try:
            # Read PCAP file as binary
            with open(self.file_path, 'rb') as f:
                data = f.read()

            # Find domains
            suspect_domains = self._extract_domains(data)

            # Analyze each domain
            for domain in suspect_domains:
                suspicious_domain = SuspiciousDomain(domain)
                suspicious_domain.analyze_characteristics()

                # Only add if it has suspicious characteristics
                if suspicious_domain.characteristics:
                    self.domains.append(suspicious_domain)

            logger.info(f"Found {len(self.domains)} suspicious domains")

        except Exception as e:
            logger.error(f"Error during domain scan: {e}")
            raise

        return self.domains

    def _extract_domains(self, data: bytes) -> Set[str]:
        """
        Extract domains from PCAP data.

        Args:
            data: Binary PCAP data

        Returns:
            Set of unique domains
        """
        config = get_config()
        suspicious_tlds = config.suspicious_tlds
        found_domains = set()

        # Create pattern for suspicious TLDs
        tld_pattern = '|'.join([re.escape(tld) for tld in suspicious_tlds])

        # Multiple patterns to catch different formats
        patterns = [
            rf"https?://([\w\-\.]+(?:{tld_pattern}))".encode(),  # URLs
            rf"Host:\s*([\w\-\.]+(?:{tld_pattern}))".encode(),  # Host headers
            rf"Referer:\s*https?://([\w\-\.]+(?:{tld_pattern}))".encode(),  # Referer headers
            rf"(?:^|[^a-zA-Z0-9\-])([\w\-\.]+(?:{tld_pattern}))".encode(),  # Standalone domains
        ]

        # Search for domains using each pattern
        for pattern in patterns:
            try:
                matches = re.findall(pattern, data)
                for match in matches:
                    try:
                        domain = match.decode('utf-8', errors='ignore').strip()
                        if domain and self._is_valid_domain(domain):
                            found_domains.add(domain)
                    except Exception:
                        continue
            except Exception as e:
                logger.warning(f"Error with pattern matching: {e}")
                continue

        return found_domains

    def _is_valid_domain(self, domain: str) -> bool:
        """
        Basic validation for domain format.

        Args:
            domain: Domain to validate

        Returns:
            True if valid format
        """
        # Basic domain pattern
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain)) and len(domain) <= 253

    def resolve_all(self):
        """Resolve IP addresses for all found domains."""
        logger.info("Resolving IP addresses for all domains...")
        for domain in self.domains:
            domain.resolve_ip()

    def get_summary(self) -> str:
        """
        Get summary of domain scan results.

        Returns:
            Formatted summary string
        """
        if not self.domains:
            return "No suspicious domains found in capture."

        summary = []
        summary.append("\n" + "=" * 70)
        summary.append("SUSPICIOUS DOMAIN SCAN RESULTS")
        summary.append("=" * 70)
        summary.append(f"Total suspicious domains found: {len(self.domains)}")
        summary.append("\nThese domains exhibit characteristics commonly associated with malicious activity.")
        summary.append("-" * 70 + "\n")

        for i, domain in enumerate(self.domains, 1):
            summary.append(f"{i}. Domain: {domain.domain}")
            summary.append(f"   IP Address: {domain.ip_address}")
            if domain.characteristics:
                summary.append("   Suspicious Characteristics:")
                for char in domain.characteristics:
                    summary.append(f"     • {char}")
            summary.append("")

        summary.append("=" * 70)
        return "\n".join(summary)

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about found domains.

        Returns:
            Dictionary with statistics
        """
        if not self.domains:
            return {'total_domains': 0}

        # Count characteristics
        all_characteristics = []
        resolved_count = 0

        for domain in self.domains:
            all_characteristics.extend(domain.characteristics)
            if domain.resolved:
                resolved_count += 1

        # Most common characteristics
        from collections import Counter
        char_counts = Counter(all_characteristics)

        return {
            'total_domains': len(self.domains),
            'resolved_domains': resolved_count,
            'unresolved_domains': len(self.domains) - resolved_count,
            'common_characteristics': dict(char_counts.most_common(5)),
        }

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """
        Convert all domains to list of dictionaries.

        Returns:
            List of domain dictionaries
        """
        return [domain.to_dict() for domain in self.domains]
