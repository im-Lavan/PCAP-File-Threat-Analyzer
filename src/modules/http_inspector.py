"""HTTP traffic inspection module."""

import pyshark
from pathlib import Path
from typing import List, Dict, Any
from collections import Counter

from src.utils.logger import get_logger

logger = get_logger(__name__)


class HTTPRequest:
    """Represents an HTTP request with extracted information."""

    def __init__(self, packet):
        """
        Initialize HTTP request wrapper.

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

            if hasattr(self.packet, 'http'):
                self.host = getattr(self.packet.http, 'host', 'Unknown')
                self.uri = getattr(self.packet.http, 'request_uri', '/')
                self.method = getattr(self.packet.http, 'request_method', 'GET')
                self.user_agent = getattr(self.packet.http, 'user_agent', 'Unknown')
                self.accept = getattr(self.packet.http, 'accept', 'Unknown')
                self.referer = getattr(self.packet.http, 'referer', 'None')
                self.full_url = f"{self.host}{self.uri}" if self.host != 'Unknown' else self.uri
            else:
                self.host = "Unknown"
                self.uri = "/"
                self.method = "Unknown"
                self.user_agent = "Unknown"
                self.accept = "Unknown"
                self.referer = "None"
                self.full_url = "Unknown"

        except AttributeError as e:
            logger.warning(f"Missing HTTP field in frame {self.packet.number}: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert request to dictionary.

        Returns:
            Dictionary with request details
        """
        return {
            'frame_number': self.frame_number,
            'timestamp': str(self.timestamp),
            'method': self.method,
            'host': self.host,
            'uri': self.uri,
            'full_url': self.full_url,
            'user_agent': self.user_agent,
            'referer': self.referer,
            'accept': self.accept,
        }

    def __str__(self) -> str:
        """String representation."""
        return f"Frame #{self.frame_number} | {self.method} {self.host}{self.uri}"


class SearchEngineActivity:
    """Represents search engine activity detected in traffic."""

    def __init__(self, engine: str, request: HTTPRequest):
        """
        Initialize search engine activity.

        Args:
            engine: Name of the search engine
            request: HTTPRequest object
        """
        self.engine = engine
        self.request = request
        self.search_query = self._extract_query()

    def _extract_query(self) -> str:
        """
        Extract search query from URI if possible.

        Returns:
            Search query or empty string
        """
        # Try to extract query parameters
        uri = self.request.uri
        if '?' in uri:
            params = uri.split('?')[1]
            # Look for common search parameter names
            for param in params.split('&'):
                if '=' in param:
                    key, value = param.split('=', 1)
                    if key.lower() in ['q', 'query', 'search', 's', 'p']:
                        return value
        return ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = self.request.to_dict()
        data['search_engine'] = self.engine
        data['search_query'] = self.search_query
        return data

    def __str__(self) -> str:
        """String representation."""
        query_str = f" | Query: {self.search_query}" if self.search_query else ""
        return f"{self.engine} | {self.request.method} {self.request.full_url}{query_str}"


class HTTPInspector:
    """Inspector for HTTP traffic in PCAP files."""

    # Known search engines and their domains
    SEARCH_ENGINES = {
        "Google": ["google.com", "google.co.uk", "google.ca"],
        "Bing": ["bing.com"],
        "Yahoo": ["search.yahoo.com", "yahoo.com"],
        "DuckDuckGo": ["duckduckgo.com"],
        "Baidu": ["baidu.com"],
        "Yandex": ["yandex.ru", "yandex.com"],
    }

    def __init__(self, file_path: Path):
        """
        Initialize HTTP inspector.

        Args:
            file_path: Path to PCAP file
        """
        self.file_path = file_path
        self.requests: List[HTTPRequest] = []
        self.search_activities: List[SearchEngineActivity] = []

    def analyze(self) -> List[HTTPRequest]:
        """
        Analyze HTTP requests in the PCAP file.

        Returns:
            List of HTTPRequest objects
        """
        logger.info(f"Starting HTTP analysis on {self.file_path}")

        try:
            # Capture only HTTP requests
            capture = pyshark.FileCapture(str(self.file_path), display_filter="http.request")

            # Process packets
            for packet in capture:
                try:
                    if hasattr(packet, 'http'):
                        http_request = HTTPRequest(packet)
                        self.requests.append(http_request)

                        # Check if it's a search engine request
                        self._check_search_engine(http_request)
                except Exception as e:
                    logger.warning(f"Error processing HTTP packet: {e}")
                    continue

            capture.close()
            logger.info(f"Found {len(self.requests)} HTTP requests, {len(self.search_activities)} search engine activities")

        except Exception as e:
            logger.error(f"Error during HTTP analysis: {e}")
            raise

        return self.requests

    def _check_search_engine(self, request: HTTPRequest):
        """
        Check if request is to a search engine.

        Args:
            request: HTTPRequest to check
        """
        # Skip POST requests (usually form submissions)
        if request.method == "POST":
            return

        # Check against known search engines
        for engine, domains in self.SEARCH_ENGINES.items():
            if any(request.host.endswith(domain) for domain in domains):
                activity = SearchEngineActivity(engine, request)
                self.search_activities.append(activity)
                break

    def get_summary(self) -> str:
        """
        Get summary of HTTP analysis.

        Returns:
            Formatted summary string
        """
        if not self.requests:
            return "No HTTP requests found in capture."

        summary = []
        summary.append("\n" + "=" * 70)
        summary.append("HTTP TRAFFIC ANALYSIS")
        summary.append("=" * 70)
        summary.append(f"Total HTTP requests found: {len(self.requests)}")
        summary.append(f"Search engine activities: {len(self.search_activities)}")
        summary.append("\n" + "-" * 70)

        if self.search_activities:
            summary.append("\nSEARCH ENGINE ACTIVITIES:")
            summary.append("-" * 70)
            for activity in self.search_activities:
                summary.append(f"\n{activity.engine}:")
                summary.append(f"  Method: {activity.request.method}")
                summary.append(f"  URL: {activity.request.full_url}")
                if activity.search_query:
                    summary.append(f"  Search Query: {activity.search_query}")
                summary.append(f"  Timestamp: {activity.request.timestamp}")
        else:
            summary.append("\nNo search engine activity detected.")

        summary.append("\n" + "=" * 70)
        return "\n".join(summary)

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about HTTP traffic.

        Returns:
            Dictionary with statistics
        """
        if not self.requests:
            return {'total_requests': 0}

        # Count methods
        methods = Counter(req.method for req in self.requests)

        # Count unique hosts
        unique_hosts = set(req.host for req in self.requests if req.host != 'Unknown')

        # Count search engines
        search_engines = Counter(activity.engine for activity in self.search_activities)

        # Most visited hosts
        host_counts = Counter(req.host for req in self.requests if req.host != 'Unknown')

        return {
            'total_requests': len(self.requests),
            'methods': dict(methods),
            'unique_hosts': len(unique_hosts),
            'most_visited_hosts': dict(host_counts.most_common(10)),
            'search_engine_usage': dict(search_engines),
            'total_search_activities': len(self.search_activities),
        }

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """
        Convert all requests to list of dictionaries.

        Returns:
            List of request dictionaries
        """
        return [request.to_dict() for request in self.requests]

    def get_search_activities_dict(self) -> List[Dict[str, Any]]:
        """
        Convert search activities to list of dictionaries.

        Returns:
            List of search activity dictionaries
        """
        return [activity.to_dict() for activity in self.search_activities]
