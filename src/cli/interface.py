"""Command-line interface for PCAP analyzer."""

import sys
import tkinter as tk
from tkinter import filedialog
from pathlib import Path
from typing import List, Optional

from src.core.analyzer import PCAPAnalyzer
from src.core.config import get_config
from src.utils.colors import Colors
from src.utils.logger import get_logger
from src.utils.validators import ValidationError

logger = get_logger(__name__)


class CLI:
    """Command-line interface for the PCAP analyzer."""

    def __init__(self):
        """Initialize CLI."""
        self.config = get_config()
        self.analyzer: Optional[PCAPAnalyzer] = None

    def display_banner(self):
        """Display application banner."""
        print(Colors.bold(Colors.colorize("=" * 70, 'CYAN')))
        print(Colors.bold(Colors.colorize("🛡️  PCAP FILE THREAT ANALYZER", 'CYAN')))
        print(Colors.bold(Colors.colorize("=" * 70, 'CYAN')))
        print(f"{Colors.CYAN}Version: {self.config.app_version}{Colors.ENDC}")
        print(f"{Colors.CYAN}Advanced Network Packet Analysis & Threat Detection{Colors.ENDC}")
        print(Colors.colorize("=" * 70, 'CYAN'))
        print()

    def display_capabilities(self):
        """Display tool capabilities."""
        print("This tool helps you analyze network capture (PCAP) files to identify:")
        print("  • Network configuration (DHCP activity)")
        print("  • Potentially malicious websites and domains")
        print("  • User browsing history (search engines)")
        print("  • File format and capture settings")
        print()
        print("PCAP files are created by network monitoring tools like Wireshark,")
        print("tcpdump, and other packet capture utilities.")
        print(Colors.colorize("=" * 70, 'CYAN'))
        print()

    def select_file(self) -> Optional[Path]:
        """
        Show file selection dialog.

        Returns:
            Path to selected file or None
        """
        print(Colors.info("📁 Opening file selection dialog..."))

        try:
            root = tk.Tk()
            root.withdraw()

            file_path = filedialog.askopenfilename(
                title="Select PCAP File",
                filetypes=[
                    ("PCAP files", "*.pcap"),
                    ("PCAP files", "*.pcapng"),
                    ("CAP files", "*.cap"),
                    ("All files", "*.*")
                ]
            )

            root.destroy()

            if file_path:
                return Path(file_path)
            else:
                print(Colors.warning("No file selected."))
                return None

        except Exception as e:
            logger.error(f"Error in file selection: {e}")
            print(Colors.error(f"Error opening file dialog: {e}"))
            return None

    def display_menu(self) -> str:
        """
        Display analysis options menu.

        Returns:
            User's choice
        """
        print("\n" + Colors.bold("🔍 ANALYSIS OPTIONS:"))
        print("  1. Analyze PCAP Global Header")
        print("  2. Analyze DHCP Packets")
        print("  3. Scan for Suspicious Domains")
        print("  4. Inspect HTTP Traffic & Search Activity")
        print("  5. Run Complete Analysis (All Options)")
        print("  0. Exit")
        print()

        choice = input(Colors.bold("Select option (0-5 or 'all'): ")).strip().lower()
        return choice

    def run_header_analysis(self):
        """Run header analysis."""
        print("\n" + Colors.info("🔍 Analyzing PCAP header..."))
        try:
            header_info = self.analyzer.analyze_header()
            print(self.analyzer.header_parser.get_summary())
        except Exception as e:
            print(Colors.error(f"❌ Header analysis failed: {e}"))
            logger.error(f"Header analysis error: {e}")

    def run_dhcp_analysis(self):
        """Run DHCP analysis."""
        print("\n" + Colors.info("🔍 Analyzing DHCP packets..."))
        try:
            self.analyzer.analyze_dhcp()
            print(self.analyzer.dhcp_analyzer.get_summary())

            # Interactive packet selection
            if self.analyzer.dhcp_analyzer.packets:
                self._dhcp_interactive_mode()

        except Exception as e:
            print(Colors.error(f"❌ DHCP analysis failed: {e}"))
            logger.error(f"DHCP analysis error: {e}")

    def _dhcp_interactive_mode(self):
        """Interactive mode for DHCP packet inspection."""
        packets = self.analyzer.dhcp_analyzer.packets

        while True:
            choice = input(f"\n{Colors.bold('Enter packet number to view details (or press Enter to continue): ')}").strip()

            if not choice:
                break

            if choice.isdigit():
                frame_num = choice
                packet = self.analyzer.dhcp_analyzer.get_packet_by_frame(frame_num)

                if packet:
                    print("\n" + Colors.bold(f"📌 Frame #{packet.frame_number}:"))
                    print(f"  Time: {packet.timestamp}")
                    print(f"  Length: {packet.length} bytes")
                    print(f"  Source MAC: {packet.src_mac}")
                    print(f"  Destination MAC: {packet.dst_mac}")
                    print(f"  Source IP: {packet.src_ip}")
                    print(f"  Destination IP: {packet.dst_ip}")
                    print(f"  DHCP Message Type: {packet.dhcp_message_type}")
                else:
                    print(Colors.warning(f"Packet #{frame_num} not found."))
            else:
                print(Colors.warning("Please enter a valid packet number."))

    def run_domain_scan(self):
        """Run domain scanning."""
        print("\n" + Colors.info("🔍 Scanning for suspicious domains..."))
        try:
            self.analyzer.analyze_domains(check_reputation=True)
            print(self.analyzer.domain_scanner.get_summary())

            # Display threat intelligence results
            if self.analyzer.threat_intel.is_enabled():
                self._display_domain_threats()

        except Exception as e:
            print(Colors.error(f"❌ Domain scan failed: {e}"))
            logger.error(f"Domain scan error: {e}")

    def _display_domain_threats(self):
        """Display threat intelligence results for domains."""
        print("\n" + Colors.bold("🛡️ THREAT INTELLIGENCE RESULTS:"))
        print("-" * 70)

        for domain in self.analyzer.domain_scanner.domains:
            if domain.threat_data:
                threat_level = domain.threat_data.get('threat_level', 'Unknown')
                score = domain.threat_data.get('abuse_score', 0)

                # Color-code based on threat level
                if 'Malicious' in threat_level:
                    color_func = Colors.error
                elif 'Suspected' in threat_level or 'Infected' in threat_level:
                    color_func = Colors.warning
                else:
                    color_func = Colors.success

                print(f"\n🌐 {domain.domain} ({domain.ip_address})")
                print(f"   Status: {color_func(threat_level)}")
                print(f"   Abuse Score: {score}%")
                print(f"   Reports: {domain.threat_data.get('total_reports', 0)}")
                print(f"   Country: {domain.threat_data.get('country', 'Unknown')}")
                print(f"   ISP: {domain.threat_data.get('isp', 'Unknown')}")

    def run_http_inspection(self):
        """Run HTTP inspection."""
        print("\n" + Colors.info("🔍 Inspecting HTTP traffic..."))
        try:
            self.analyzer.analyze_http()
            print(self.analyzer.http_inspector.get_summary())
        except Exception as e:
            print(Colors.error(f"❌ HTTP inspection failed: {e}"))
            logger.error(f"HTTP inspection error: {e}")

    def run_complete_analysis(self):
        """Run complete analysis."""
        print("\n" + Colors.info("🔍 Running complete analysis..."))
        print(Colors.info("This may take a few minutes depending on file size..."))
        print()

        try:
            self.analyzer.analyze_all(check_reputation=True)

            # Display all summaries
            self.run_header_analysis()
            print(self.analyzer.dhcp_analyzer.get_summary())
            print(self.analyzer.domain_scanner.get_summary())
            self._display_domain_threats()
            print(self.analyzer.http_inspector.get_summary())

            # Print final summary
            self.analyzer.print_summary()

        except Exception as e:
            print(Colors.error(f"❌ Complete analysis failed: {e}"))
            logger.error(f"Complete analysis error: {e}")

    def generate_reports(self):
        """Generate and save reports."""
        print("\n" + Colors.info("📄 Generating reports..."))

        try:
            output_files = self.analyzer.generate_reports()

            print(Colors.success("\n✅ Reports generated successfully:"))
            for fmt, path in output_files.items():
                if fmt != 'console':
                    print(f"  • {fmt.upper()}: {path}")

        except Exception as e:
            print(Colors.error(f"❌ Report generation failed: {e}"))
            logger.error(f"Report generation error: {e}")

    def run(self):
        """Main CLI execution loop."""
        # Display banner
        self.display_banner()
        self.display_capabilities()

        # File selection
        file_path = self.select_file()

        if not file_path:
            print(Colors.warning("No file selected. Exiting."))
            return

        print(Colors.success(f"\n✅ Selected file: {file_path}"))

        # Initialize analyzer
        try:
            self.analyzer = PCAPAnalyzer(str(file_path))
            print(Colors.success("✅ Analyzer initialized successfully"))
        except ValidationError as e:
            print(Colors.error(f"❌ File validation failed: {e}"))
            return
        except Exception as e:
            print(Colors.error(f"❌ Error initializing analyzer: {e}"))
            logger.error(f"Initialization error: {e}")
            return

        # Main menu loop
        while True:
            choice = self.display_menu()

            if choice in ['0', 'exit', 'quit']:
                print(Colors.info("\n👋 Thank you for using PCAP Threat Analyzer!"))
                break
            elif choice == '1':
                self.run_header_analysis()
            elif choice == '2':
                self.run_dhcp_analysis()
            elif choice == '3':
                self.run_domain_scan()
            elif choice == '4':
                self.run_http_inspection()
            elif choice in ['5', 'all']:
                self.run_complete_analysis()
                # Ask about report generation
                gen_reports = input(f"\n{Colors.bold('Generate report files? (y/n): ')}").strip().lower()
                if gen_reports == 'y':
                    self.generate_reports()
            else:
                print(Colors.warning("Invalid option. Please try again."))

        print()


def main():
    """Main entry point."""
    try:
        cli = CLI()
        cli.run()
    except KeyboardInterrupt:
        print(Colors.warning("\n\nOperation cancelled by user."))
        sys.exit(0)
    except Exception as e:
        print(Colors.error(f"\n❌ Unexpected error: {e}"))
        logger.error(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
