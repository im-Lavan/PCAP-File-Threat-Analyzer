"""DHCP packet analysis module."""

import pyshark
from pathlib import Path
from typing import List, Dict, Any, Optional

from src.utils.logger import get_logger

logger = get_logger(__name__)


class DHCPPacket:
    """Represents a single DHCP packet with extracted information."""

    def __init__(self, packet):
        """
        Initialize DHCP packet wrapper.

        Args:
            packet: PyShark packet object
        """
        self.packet = packet
        self._extract_info()

    def _extract_info(self):
        """Extract relevant information from the packet."""
        try:
            self.frame_number = self.packet.number
            self.timestamp = self.packet.sniff_time
            self.length = int(self.packet.length)

            # Ethernet layer
            if hasattr(self.packet, 'eth'):
                self.src_mac = self.packet.eth.src
                self.dst_mac = self.packet.eth.dst
            else:
                self.src_mac = "N/A"
                self.dst_mac = "N/A"

            # IP layer
            if hasattr(self.packet, 'ip'):
                self.src_ip = self.packet.ip.src
                self.dst_ip = self.packet.ip.dst
            else:
                self.src_ip = "N/A"
                self.dst_ip = "N/A"

            # DHCP layer
            if hasattr(self.packet, 'dhcp'):
                self.dhcp_message_type = self.packet.dhcp.option_dhcp
                # Try to extract client hostname if available
                self.client_hostname = getattr(self.packet.dhcp, 'option_hostname', 'N/A')
            else:
                self.dhcp_message_type = "Unknown"
                self.client_hostname = "N/A"

        except AttributeError as e:
            logger.warning(f"Missing DHCP field in frame {self.packet.number}: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert packet information to dictionary.

        Returns:
            Dictionary with packet details
        """
        return {
            'frame_number': self.frame_number,
            'timestamp': str(self.timestamp),
            'length': self.length,
            'src_mac': self.src_mac,
            'dst_mac': self.dst_mac,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'dhcp_message_type': self.dhcp_message_type,
            'client_hostname': self.client_hostname,
        }

    def __str__(self) -> str:
        """String representation of the packet."""
        return (
            f"Frame #{self.frame_number} | {self.timestamp} | "
            f"{self.dhcp_message_type} | {self.src_mac} -> {self.dst_mac}"
        )


class DHCPAnalyzer:
    """Analyzer for DHCP traffic in PCAP files."""

    def __init__(self, file_path: Path):
        """
        Initialize DHCP analyzer.

        Args:
            file_path: Path to PCAP file
        """
        self.file_path = file_path
        self.packets: List[DHCPPacket] = []

    def analyze(self) -> List[DHCPPacket]:
        """
        Analyze DHCP packets in the PCAP file.

        Returns:
            List of DHCPPacket objects

        Raises:
            Exception: If analysis fails
        """
        logger.info(f"Starting DHCP analysis on {self.file_path}")

        try:
            # Capture only DHCP packets
            capture = pyshark.FileCapture(str(self.file_path), display_filter="dhcp")

            # Process packets
            for packet in capture:
                try:
                    dhcp_packet = DHCPPacket(packet)
                    self.packets.append(dhcp_packet)
                except Exception as e:
                    logger.warning(f"Error processing DHCP packet: {e}")
                    continue

            capture.close()
            logger.info(f"Found {len(self.packets)} DHCP packets")

        except Exception as e:
            logger.error(f"Error during DHCP analysis: {e}")
            raise

        return self.packets

    def get_packet_by_frame(self, frame_number: str) -> Optional[DHCPPacket]:
        """
        Get a specific packet by frame number.

        Args:
            frame_number: Frame number as string

        Returns:
            DHCPPacket or None if not found
        """
        for packet in self.packets:
            if packet.frame_number == frame_number:
                return packet
        return None

    def get_summary(self) -> str:
        """
        Get a summary of DHCP analysis.

        Returns:
            Formatted summary string
        """
        if not self.packets:
            return "No DHCP packets found in capture."

        summary = []
        summary.append("\n" + "=" * 70)
        summary.append("DHCP PACKET ANALYSIS")
        summary.append("=" * 70)
        summary.append(f"Total DHCP packets found: {len(self.packets)}")
        summary.append("\nDHCP packets reveal:")
        summary.append("  • Devices requesting network configuration")
        summary.append("  • IP address assignments")
        summary.append("  • Network device activity patterns")
        summary.append("\n" + "-" * 70)

        # List all packets
        for i, packet in enumerate(self.packets, 1):
            summary.append(f"{i}. {packet}")

        summary.append("=" * 70)
        return "\n".join(summary)

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about DHCP traffic.

        Returns:
            Dictionary with statistics
        """
        if not self.packets:
            return {'total_packets': 0}

        # Count message types
        message_types = {}
        unique_clients = set()

        for packet in self.packets:
            # Count message types
            msg_type = packet.dhcp_message_type
            message_types[msg_type] = message_types.get(msg_type, 0) + 1

            # Track unique clients
            if packet.src_mac != "N/A":
                unique_clients.add(packet.src_mac)

        return {
            'total_packets': len(self.packets),
            'message_types': message_types,
            'unique_clients': len(unique_clients),
            'client_macs': list(unique_clients),
        }

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """
        Convert all packets to list of dictionaries.

        Returns:
            List of packet dictionaries
        """
        return [packet.to_dict() for packet in self.packets]
