"""Report generation module for analysis results."""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List

from src.core.config import get_config
from src.utils.logger import get_logger

logger = get_logger(__name__)


class AnalysisReport:
    """Container for complete analysis results."""

    def __init__(self, pcap_file: Path):
        """
        Initialize analysis report.

        Args:
            pcap_file: Path to analyzed PCAP file
        """
        self.pcap_file = pcap_file
        self.timestamp = datetime.now()
        self.header_info = {}
        self.dhcp_results = []
        self.domain_results = []
        self.http_results = []
        self.search_activities = []
        self.statistics = {}
        self.config = get_config()

    def set_header_info(self, header_info: Dict[str, Any]):
        """Set PCAP header information."""
        self.header_info = header_info

    def set_dhcp_results(self, dhcp_results: List[Dict[str, Any]], statistics: Dict[str, Any] = None):
        """Set DHCP analysis results."""
        self.dhcp_results = dhcp_results
        if statistics:
            self.statistics['dhcp'] = statistics

    def set_domain_results(self, domain_results: List[Dict[str, Any]], statistics: Dict[str, Any] = None):
        """Set domain scanning results."""
        self.domain_results = domain_results
        if statistics:
            self.statistics['domains'] = statistics

    def set_http_results(self, http_results: List[Dict[str, Any]], search_activities: List[Dict[str, Any]] = None, statistics: Dict[str, Any] = None):
        """Set HTTP inspection results."""
        self.http_results = http_results
        if search_activities:
            self.search_activities = search_activities
        if statistics:
            self.statistics['http'] = statistics

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert report to dictionary.

        Returns:
            Dictionary representation of the report
        """
        return {
            'metadata': {
                'pcap_file': str(self.pcap_file.name),
                'file_path': str(self.pcap_file),
                'file_size': self.pcap_file.stat().st_size,
                'analysis_timestamp': self.timestamp.isoformat(),
                'analyzer_version': self.config.app_version,
            },
            'header': self.header_info,
            'dhcp': {
                'packets': self.dhcp_results,
                'statistics': self.statistics.get('dhcp', {}),
            },
            'domains': {
                'suspicious_domains': self.domain_results,
                'statistics': self.statistics.get('domains', {}),
            },
            'http': {
                'requests': self.http_results,
                'search_activities': self.search_activities,
                'statistics': self.statistics.get('http', {}),
            },
        }


class ReportGenerator:
    """Generator for analysis reports in various formats."""

    def __init__(self):
        """Initialize report generator."""
        self.config = get_config()

    def generate_json(self, report: AnalysisReport, output_path: Path = None) -> Path:
        """
        Generate JSON report.

        Args:
            report: AnalysisReport object
            output_path: Custom output path (optional)

        Returns:
            Path to generated report
        """
        if output_path is None:
            report_dir = self.config.report_dir
            timestamp = report.timestamp.strftime('%Y%m%d_%H%M%S')
            filename = f"pcap_analysis_{timestamp}.json"
            output_path = report_dir / filename

        try:
            with open(output_path, 'w') as f:
                json.dump(report.to_dict(), f, indent=2, default=str)

            logger.info(f"JSON report generated: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"Error generating JSON report: {e}")
            raise

    def generate_html(self, report: AnalysisReport, output_path: Path = None) -> Path:
        """
        Generate HTML report.

        Args:
            report: AnalysisReport object
            output_path: Custom output path (optional)

        Returns:
            Path to generated report
        """
        if output_path is None:
            report_dir = self.config.report_dir
            timestamp = report.timestamp.strftime('%Y%m%d_%H%M%S')
            filename = f"pcap_analysis_{timestamp}.html"
            output_path = report_dir / filename

        try:
            html_content = self._generate_html_content(report)

            with open(output_path, 'w') as f:
                f.write(html_content)

            logger.info(f"HTML report generated: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"Error generating HTML report: {e}")
            raise

    def _generate_html_content(self, report: AnalysisReport) -> str:
        """Generate HTML content for report."""
        data = report.to_dict()
        metadata = data['metadata']

        # Calculate summary statistics
        total_dhcp = len(data['dhcp']['packets'])
        total_domains = len(data['domains']['suspicious_domains'])
        total_http = len(data['http']['requests'])
        total_searches = len(data['http']['search_activities'])

        # Count threats
        high_threat_domains = sum(1 for d in data['domains']['suspicious_domains']
                                   if d.get('threat_data', {}).get('threat_level') == 'Highly Malicious')

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PCAP Analysis Report - {metadata['pcap_file']}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px 10px 0 0; }}
        .header h1 {{ font-size: 2em; margin-bottom: 10px; }}
        .header .meta {{ opacity: 0.9; font-size: 0.9em; }}
        .content {{ padding: 30px; }}
        .section {{ margin-bottom: 40px; }}
        .section h2 {{ color: #333; border-bottom: 3px solid #667eea; padding-bottom: 10px; margin-bottom: 20px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: #f8f9fa; padding: 20px; border-radius: 8px; border-left: 4px solid #667eea; }}
        .stat-card .number {{ font-size: 2em; font-weight: bold; color: #667eea; }}
        .stat-card .label {{ color: #666; margin-top: 5px; }}
        .threat-high {{ border-left-color: #dc3545; }}
        .threat-high .number {{ color: #dc3545; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #f8f9fa; font-weight: 600; color: #333; }}
        tr:hover {{ background: #f8f9fa; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 0.85em; font-weight: 600; }}
        .badge-danger {{ background: #dc3545; color: white; }}
        .badge-warning {{ background: #ffc107; color: #333; }}
        .badge-success {{ background: #28a745; color: white; }}
        .badge-info {{ background: #17a2b8; color: white; }}
        .footer {{ text-align: center; padding: 20px; color: #666; font-size: 0.9em; border-top: 1px solid #ddd; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ PCAP Threat Analysis Report</h1>
            <div class="meta">
                <p><strong>File:</strong> {metadata['pcap_file']} ({metadata['file_size']:,} bytes)</p>
                <p><strong>Analyzed:</strong> {metadata['analysis_timestamp']}</p>
                <p><strong>Analyzer Version:</strong> {metadata['analyzer_version']}</p>
            </div>
        </div>

        <div class="content">
            <!-- Summary Statistics -->
            <div class="section">
                <h2>📊 Summary</h2>
                <div class="stats-grid">
                    <div class="stat-card">
                        <div class="number">{total_dhcp}</div>
                        <div class="label">DHCP Packets</div>
                    </div>
                    <div class="stat-card threat-high">
                        <div class="number">{total_domains}</div>
                        <div class="label">Suspicious Domains</div>
                    </div>
                    <div class="stat-card">
                        <div class="number">{total_http}</div>
                        <div class="label">HTTP Requests</div>
                    </div>
                    <div class="stat-card">
                        <div class="number">{total_searches}</div>
                        <div class="label">Search Activities</div>
                    </div>
                </div>
            </div>

            <!-- PCAP Header -->
            <div class="section">
                <h2>📄 PCAP Header Information</h2>
                <table>
                    <tr><th>Property</th><th>Value</th></tr>
"""

        # Add header info
        if report.header_info:
            for key, value in report.header_info.items():
                html += f"                    <tr><td>{key.replace('_', ' ').title()}</td><td>{value}</td></tr>\n"

        html += """                </table>
            </div>

            <!-- Suspicious Domains -->
"""

        if data['domains']['suspicious_domains']:
            html += """            <div class="section">
                <h2>⚠️ Suspicious Domains</h2>
                <table>
                    <tr>
                        <th>Domain</th>
                        <th>IP Address</th>
                        <th>Characteristics</th>
                        <th>Threat Level</th>
                    </tr>
"""
            for domain in data['domains']['suspicious_domains']:
                characteristics = '<br>'.join(domain.get('characteristics', []))
                threat_level = domain.get('threat_data', {}).get('threat_level', 'Unknown')
                badge_class = 'badge-danger' if 'Malicious' in threat_level else 'badge-warning'

                html += f"""                    <tr>
                        <td><strong>{domain['domain']}</strong></td>
                        <td>{domain['ip_address']}</td>
                        <td>{characteristics}</td>
                        <td><span class="badge {badge_class}">{threat_level}</span></td>
                    </tr>
"""

            html += """                </table>
            </div>
"""

        # Search Activities
        if data['http']['search_activities']:
            html += """            <div class="section">
                <h2>🔍 Search Engine Activities</h2>
                <table>
                    <tr>
                        <th>Search Engine</th>
                        <th>URL</th>
                        <th>Timestamp</th>
                    </tr>
"""
            for activity in data['http']['search_activities']:
                html += f"""                    <tr>
                        <td><span class="badge badge-info">{activity['search_engine']}</span></td>
                        <td>{activity['full_url']}</td>
                        <td>{activity['timestamp']}</td>
                    </tr>
"""

            html += """                </table>
            </div>
"""

        html += f"""        </div>

        <div class="footer">
            <p>Generated by PCAP File Threat Analyzer v{metadata['analyzer_version']}</p>
            <p>© {datetime.now().year} - For Security Analysis Purposes</p>
        </div>
    </div>
</body>
</html>"""

        return html

    def generate_console_summary(self, report: AnalysisReport) -> str:
        """
        Generate console-friendly summary.

        Args:
            report: AnalysisReport object

        Returns:
            Formatted summary string
        """
        data = report.to_dict()
        lines = []

        lines.append("\n" + "=" * 70)
        lines.append("ANALYSIS COMPLETE")
        lines.append("=" * 70)
        lines.append(f"File: {data['metadata']['pcap_file']}")
        lines.append(f"Timestamp: {data['metadata']['analysis_timestamp']}")
        lines.append("\nSummary:")
        lines.append(f"  • DHCP Packets: {len(data['dhcp']['packets'])}")
        lines.append(f"  • Suspicious Domains: {len(data['domains']['suspicious_domains'])}")
        lines.append(f"  • HTTP Requests: {len(data['http']['requests'])}")
        lines.append(f"  • Search Activities: {len(data['http']['search_activities'])}")
        lines.append("=" * 70)

        return "\n".join(lines)
