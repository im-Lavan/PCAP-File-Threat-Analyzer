"""PCAP global header parsing module."""

import struct
from pathlib import Path
from typing import Dict, Any

from src.utils.logger import get_logger

logger = get_logger(__name__)


class PCAPHeader:
    """PCAP global header analyzer."""

    # Magic numbers for different PCAP formats
    MAGIC_NUMBERS = {
        0xa1b2c3d4: "Big Endian (Standard PCAP)",
        0xd4c3b2a1: "Little Endian (Standard PCAP)",
        0xa1b23c4d: "Big Endian with Nanosecond Timestamps",
        0x4d3cb2a1: "Little Endian with Nanosecond Timestamps",
    }

    # Data link types
    LINK_TYPES = {
        0: "NULL",
        1: "Ethernet",
        6: "Token Ring",
        7: "ARCnet",
        8: "SLIP",
        9: "PPP",
        10: "FDDI",
        105: "IEEE 802.11 Wireless",
        127: "IEEE 802.11 Radiotap",
        228: "IPv4",
        229: "IPv6",
    }

    def __init__(self, file_path: Path):
        """
        Initialize header parser.

        Args:
            file_path: Path to PCAP file
        """
        self.file_path = file_path
        self.header_data = None

    def parse(self) -> Dict[str, Any]:
        """
        Parse the PCAP global header.

        Returns:
            Dictionary containing header information

        Raises:
            ValueError: If header cannot be parsed
        """
        try:
            with open(self.file_path, 'rb') as f:
                # Read first 24 bytes (global header)
                global_header = f.read(24)

                if len(global_header) < 24:
                    raise ValueError("File too small to contain valid PCAP header")

                # Unpack binary data
                # Format: I H H i I I I
                # I = 4-byte unsigned integer
                # H = 2-byte unsigned short integer
                # i = 4-byte signed integer
                magic_number, major_version, minor_version, thiszone, sigfigs, snap_length, data_link_type = \
                    struct.unpack('I H H i I I I', global_header)

                # Determine endianness and format
                endianness = self.MAGIC_NUMBERS.get(magic_number, f"Unknown (0x{magic_number:x})")
                link_type_name = self.LINK_TYPES.get(data_link_type, f"Unknown ({data_link_type})")

                self.header_data = {
                    'header_length': len(global_header),
                    'magic_number': hex(magic_number),
                    'magic_number_decimal': magic_number,
                    'endianness': endianness,
                    'major_version': major_version,
                    'minor_version': minor_version,
                    'version': f"{major_version}.{minor_version}",
                    'thiszone': thiszone,
                    'sigfigs': sigfigs,
                    'snap_length': snap_length,
                    'data_link_type': data_link_type,
                    'data_link_name': link_type_name,
                    'is_valid': magic_number in self.MAGIC_NUMBERS,
                }

                logger.info(f"Parsed PCAP header: {self.header_data['version']}, {endianness}")
                return self.header_data

        except struct.error as e:
            logger.error(f"Error unpacking header: {e}")
            raise ValueError(f"Invalid PCAP header format: {e}")
        except Exception as e:
            logger.error(f"Error reading PCAP header: {e}")
            raise

    def get_summary(self) -> str:
        """
        Get a human-readable summary of the header.

        Returns:
            Formatted summary string
        """
        if not self.header_data:
            return "Header not parsed yet. Call parse() first."

        summary = []
        summary.append("=" * 60)
        summary.append("PCAP GLOBAL HEADER INFORMATION")
        summary.append("=" * 60)
        summary.append(f"File: {self.file_path.name}")
        summary.append(f"Header Length: {self.header_data['header_length']} bytes")
        summary.append(f"Magic Number: {self.header_data['magic_number']} ({self.header_data['endianness']})")
        summary.append(f"Version: {self.header_data['version']}")
        summary.append(f"Snap Length: {self.header_data['snap_length']} bytes")
        summary.append(f"Data Link Type: {self.header_data['data_link_type']} ({self.header_data['data_link_name']})")
        summary.append(f"Valid PCAP: {'Yes' if self.header_data['is_valid'] else 'No'}")
        summary.append("=" * 60)

        return "\n".join(summary)

    def is_valid(self) -> bool:
        """
        Check if the PCAP header is valid.

        Returns:
            True if valid, False otherwise
        """
        if not self.header_data:
            try:
                self.parse()
            except Exception:
                return False

        return self.header_data.get('is_valid', False)
