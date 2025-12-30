"""Main analyzer orchestrating all analysis modules."""

from pathlib import Path
from typing import Dict, Any, List, Optional

from src.core.config import get_config
from src.utils.logger import get_logger
from src.utils.validators import validate_pcap_file
from src.modules.header_parser import PCAPHeader
from src.modules.dhcp_analyzer import DHCPAnalyzer
from src.modules.domain_scanner import DomainScanner
from src.modules.http_inspector import HTTPInspector
from src.intelligence.threat_intel import ThreatIntelligenceManager
from src.reporting.report_generator import AnalysisReport, ReportGenerator

logger = get_logger(__name__)


class PCAPAnalyzer:
    """Main analyzer class that orchestrates all analysis components."""

    def __init__(self, pcap_file: str):
        """
        Initialize PCAP analyzer.

        Args:
            pcap_file: Path to PCAP file

        Raises:
            ValueError: If file validation fails
        """
        logger.info(f"Initializing PCAP analyzer for {pcap_file}")

        # Validate PCAP file
        self.file_path = validate_pcap_file(pcap_file)

        # Initialize configuration
        self.config = get_config()

        # Initialize analysis modules
        self.header_parser = PCAPHeader(self.file_path)
        self.dhcp_analyzer = DHCPAnalyzer(self.file_path)
        self.domain_scanner = DomainScanner(self.file_path)
        self.http_inspector = HTTPInspector(self.file_path)

        # Initialize threat intelligence
        self.threat_intel = ThreatIntelligenceManager()

        # Initialize report
        self.report = AnalysisReport(self.file_path)

        logger.info("Analyzer initialized successfully")

    def analyze_header(self) -> Dict[str, Any]:
        """
        Analyze PCAP global header.

        Returns:
            Dictionary with header information
        """
        logger.info("Analyzing PCAP header...")
        try:
            header_info = self.header_parser.parse()
            self.report.set_header_info(header_info)
            logger.info("Header analysis complete")
            return header_info
        except Exception as e:
            logger.error(f"Header analysis failed: {e}")
            raise

    def analyze_dhcp(self) -> List[Dict[str, Any]]:
        """
        Analyze DHCP packets.

        Returns:
            List of DHCP packet dictionaries
        """
        logger.info("Analyzing DHCP packets...")
        try:
            packets = self.dhcp_analyzer.analyze()
            statistics = self.dhcp_analyzer.get_statistics()
            packet_dicts = self.dhcp_analyzer.to_dict_list()
            self.report.set_dhcp_results(packet_dicts, statistics)
            logger.info(f"DHCP analysis complete: found {len(packets)} packets")
            return packet_dicts
        except Exception as e:
            logger.error(f"DHCP analysis failed: {e}")
            raise

    def analyze_domains(self, check_reputation: bool = True) -> List[Dict[str, Any]]:
        """
        Scan for suspicious domains.

        Args:
            check_reputation: Whether to check IP reputation (default: True)

        Returns:
            List of suspicious domain dictionaries
        """
        logger.info("Scanning for suspicious domains...")
        try:
            domains = self.domain_scanner.scan()

            # Resolve IPs
            self.domain_scanner.resolve_all()

            # Check reputation if enabled
            if check_reputation and self.threat_intel.is_enabled():
                logger.info("Checking domain reputation...")
                for domain in self.domain_scanner.domains:
                    if domain.resolved:
                        reputation = self.threat_intel.check_ip(domain.ip_address)
                        if reputation:
                            domain.threat_data = reputation.to_dict()

            statistics = self.domain_scanner.get_statistics()
            domain_dicts = self.domain_scanner.to_dict_list()
            self.report.set_domain_results(domain_dicts, statistics)

            logger.info(f"Domain scan complete: found {len(domains)} suspicious domains")
            return domain_dicts

        except Exception as e:
            logger.error(f"Domain scan failed: {e}")
            raise

    def analyze_http(self) -> List[Dict[str, Any]]:
        """
        Analyze HTTP traffic.

        Returns:
            List of HTTP request dictionaries
        """
        logger.info("Analyzing HTTP traffic...")
        try:
            requests = self.http_inspector.analyze()
            statistics = self.http_inspector.get_statistics()
            request_dicts = self.http_inspector.to_dict_list()
            search_activities = self.http_inspector.get_search_activities_dict()

            self.report.set_http_results(request_dicts, search_activities, statistics)

            logger.info(f"HTTP analysis complete: found {len(requests)} requests")
            return request_dicts

        except Exception as e:
            logger.error(f"HTTP analysis failed: {e}")
            raise

    def analyze_all(self, check_reputation: bool = True) -> AnalysisReport:
        """
        Run all analyses.

        Args:
            check_reputation: Whether to check IP reputation

        Returns:
            Complete AnalysisReport
        """
        logger.info("Starting complete PCAP analysis...")

        try:
            # Run all analyses
            self.analyze_header()
            self.analyze_dhcp()
            self.analyze_domains(check_reputation)
            self.analyze_http()

            logger.info("Complete analysis finished successfully")
            return self.report

        except Exception as e:
            logger.error(f"Analysis failed: {e}")
            raise

    def generate_reports(self, formats: List[str] = None) -> Dict[str, Path]:
        """
        Generate reports in specified formats.

        Args:
            formats: List of formats ('json', 'html', 'console'). If None, uses config.

        Returns:
            Dictionary mapping format to output path
        """
        if formats is None:
            formats = self.config.get('output.formats', ['console', 'json'])

        logger.info(f"Generating reports: {formats}")

        generator = ReportGenerator()
        output_files = {}

        try:
            for fmt in formats:
                if fmt == 'json':
                    path = generator.generate_json(self.report)
                    output_files['json'] = path
                elif fmt == 'html':
                    path = generator.generate_html(self.report)
                    output_files['html'] = path
                elif fmt == 'console':
                    summary = generator.generate_console_summary(self.report)
                    print(summary)
                    output_files['console'] = 'printed'
                else:
                    logger.warning(f"Unknown format: {fmt}")

            logger.info("Report generation complete")
            return output_files

        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            raise

    def get_report(self) -> AnalysisReport:
        """
        Get the analysis report.

        Returns:
            AnalysisReport object
        """
        return self.report

    def print_summary(self):
        """Print a summary of analysis results to console."""
        print("\n" + "=" * 70)
        print("PCAP ANALYSIS SUMMARY")
        print("=" * 70)
        print(f"File: {self.file_path.name}")
        print("\n📊 Results:")

        # Header
        if self.report.header_info:
            print(f"  ✓ Header analyzed")

        # DHCP
        dhcp_count = len(self.report.dhcp_results)
        print(f"  ✓ DHCP packets: {dhcp_count}")

        # Domains
        domain_count = len(self.report.domain_results)
        if domain_count > 0:
            print(f"  ⚠ Suspicious domains: {domain_count}")
        else:
            print(f"  ✓ No suspicious domains found")

        # HTTP
        http_count = len(self.report.http_results)
        search_count = len(self.report.search_activities)
        print(f"  ✓ HTTP requests: {http_count}")
        print(f"  ✓ Search activities: {search_count}")

        print("=" * 70)
