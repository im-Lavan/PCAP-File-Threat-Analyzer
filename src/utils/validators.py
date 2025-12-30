"""Input validation utilities."""

import os
import re
from pathlib import Path
from typing import Optional, List


class ValidationError(Exception):
    """Custom exception for validation errors."""
    pass


def validate_file_path(file_path: str, allowed_extensions: List[str] = None) -> Path:
    """
    Validate and sanitize a file path.

    Args:
        file_path: Path to validate
        allowed_extensions: List of allowed file extensions (e.g., ['.pcap', '.pcapng'])

    Returns:
        Validated Path object

    Raises:
        ValidationError: If validation fails
    """
    if not file_path:
        raise ValidationError("File path cannot be empty")

    # Convert to Path object
    path = Path(file_path).resolve()

    # Check for directory traversal attempts
    try:
        path.relative_to(Path.cwd())
    except ValueError:
        # File is outside current directory, which is okay, but check for suspicious patterns
        path_str = str(path)
        if '..' in path_str or path_str.startswith('/etc') or path_str.startswith('/sys'):
            raise ValidationError(f"Suspicious file path detected: {file_path}")

    # Check if file exists
    if not path.exists():
        raise ValidationError(f"File does not exist: {file_path}")

    # Check if it's a file (not a directory)
    if not path.is_file():
        raise ValidationError(f"Path is not a file: {file_path}")

    # Check file extension
    if allowed_extensions:
        if path.suffix.lower() not in [ext.lower() for ext in allowed_extensions]:
            raise ValidationError(
                f"Invalid file extension. Allowed: {', '.join(allowed_extensions)}"
            )

    # Check file size (basic check)
    file_size = path.stat().st_size
    if file_size == 0:
        raise ValidationError("File is empty")

    # Check read permissions
    if not os.access(path, os.R_OK):
        raise ValidationError(f"No read permission for file: {file_path}")

    return path


def validate_pcap_file(file_path: str) -> Path:
    """
    Validate a PCAP file.

    Args:
        file_path: Path to PCAP file

    Returns:
        Validated Path object

    Raises:
        ValidationError: If validation fails
    """
    allowed_extensions = ['.pcap', '.pcapng', '.cap']
    path = validate_file_path(file_path, allowed_extensions)

    # Additional PCAP-specific validation
    # Check magic number (first 4 bytes)
    try:
        with open(path, 'rb') as f:
            magic = f.read(4)
            # PCAP magic numbers
            valid_magic = [
                b'\xa1\xb2\xc3\xd4',  # Standard PCAP
                b'\xd4\xc3\xb2\xa1',  # Standard PCAP (little endian)
                b'\xa1\xb2\x3c\x4d',  # PCAP with nanosecond timestamps
                b'\x4d\x3c\xb2\xa1',  # PCAP with nanosecond timestamps (little endian)
                b'\x0a\x0d\x0d\x0a',  # PCAPNG
            ]
            if magic not in valid_magic:
                raise ValidationError(f"Invalid PCAP file format (bad magic number)")
    except Exception as e:
        if isinstance(e, ValidationError):
            raise
        raise ValidationError(f"Error reading PCAP file: {str(e)}")

    return path


def sanitize_domain(domain: str) -> str:
    """
    Sanitize and validate a domain name.

    Args:
        domain: Domain name to sanitize

    Returns:
        Sanitized domain name

    Raises:
        ValidationError: If domain is invalid
    """
    if not domain:
        raise ValidationError("Domain cannot be empty")

    # Remove whitespace
    domain = domain.strip()

    # Basic domain validation pattern
    domain_pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'

    if not re.match(domain_pattern, domain):
        raise ValidationError(f"Invalid domain format: {domain}")

    # Check length
    if len(domain) > 253:
        raise ValidationError(f"Domain name too long: {domain}")

    return domain.lower()


def sanitize_ip(ip: str) -> str:
    """
    Sanitize and validate an IP address.

    Args:
        ip: IP address to sanitize

    Returns:
        Sanitized IP address

    Raises:
        ValidationError: If IP is invalid
    """
    if not ip:
        raise ValidationError("IP address cannot be empty")

    # Remove whitespace
    ip = ip.strip()

    # IPv4 pattern
    ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'

    if not re.match(ipv4_pattern, ip):
        raise ValidationError(f"Invalid IPv4 address: {ip}")

    return ip


def sanitize_user_input(user_input: str, max_length: int = 1000) -> str:
    """
    Sanitize general user input to prevent injection attacks.

    Args:
        user_input: User input to sanitize
        max_length: Maximum allowed length

    Returns:
        Sanitized input

    Raises:
        ValidationError: If input contains suspicious content
    """
    if not user_input:
        return ""

    # Check length
    if len(user_input) > max_length:
        raise ValidationError(f"Input too long (max {max_length} characters)")

    # Remove null bytes
    user_input = user_input.replace('\x00', '')

    # Check for suspicious patterns (basic XSS/injection prevention)
    suspicious_patterns = [
        r'<script',
        r'javascript:',
        r'onerror=',
        r'onclick=',
        r'\x00',
        r'\.\./',
        r'\\x',
    ]

    for pattern in suspicious_patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            raise ValidationError("Input contains suspicious content")

    return user_input.strip()
