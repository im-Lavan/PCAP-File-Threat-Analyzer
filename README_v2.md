# 🛡️ PCAP File Threat Analyzer v2.0

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Professional-grade network packet analysis and threat detection tool**

## 🎯 Overview

PCAP File Threat Analyzer is an advanced cybersecurity tool designed to analyze network packet captures for potential threats, suspicious domains, and malicious activity. Built with a modular, extensible architecture suitable for both educational and professional use.

### Version 2.0 Highlights
- ✨ **Modular Architecture**: Clean separation of concerns
- 🔒 **Secure by Design**: Environment-based secrets management
- 📊 **Multi-Format Reports**: JSON, HTML, and console output
- 🧪 **Tested**: Unit tests for critical components
- 📚 **Documented**: Comprehensive guides and API docs
- 🚀 **Extensible**: Easy to add new analysis modules

## 🧰 Key Features

### Analysis Capabilities
- **Global Header Analysis** – Validates PCAP structure and metadata
- **DHCP Frame Analysis** – Maps network device configurations
- **Suspicious Domain Detection** – Identifies risky TLDs (.top, .tk, etc.)
- **Threat Intelligence** – AbuseIPDB integration for IP reputation
- **HTTP Traffic Inspection** – Analyzes web traffic and search activity

### Professional Features
- Modular, object-oriented design
- Comprehensive logging system
- Input validation and sanitization
- Rate limiting for API calls
- Caching for performance
- Configuration management
- Multiple report formats

## 🧠 Technical Stack

- **Language**: Python 3.8+
- **Core Libraries**:
  - `pyshark` - Packet analysis
  - `requests` - HTTP API calls
  - `pyyaml` - Configuration
  - `python-dotenv` - Environment management
- **Threat Intelligence**: AbuseIPDB API (extensible to VirusTotal, OTX, etc.)
- **Architecture**: Modular with clear separation of concerns

## 📦 Installation

### Prerequisites
```bash
# Ubuntu/Debian
sudo apt update && sudo apt install python3 python3-pip tshark

# macOS
brew install python wireshark

# Windows
# Install Python from python.org
# Install Wireshark from wireshark.org
```

### Quick Start
```bash
# 1. Clone repository
git clone https://github.com/im-Lavan/PCAP-File-Threat-Analyzer.git
cd PCAP-File-Threat-Analyzer

# 2. Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure API keys
cp .env.example .env
nano .env  # Add your AbuseIPDB API key

# 5. Run the analyzer
python run.py
```

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for detailed instructions.

## ▶️ Usage

### Interactive Mode
```bash
python run.py
```

The tool will:
1. Display a file selection dialog
2. Load and validate the PCAP file
3. Present an analysis menu
4. Generate reports based on your selection

### Programmatic Usage
```python
from src.core.analyzer import PCAPAnalyzer

# Initialize analyzer
analyzer = PCAPAnalyzer("path/to/capture.pcap")

# Run complete analysis
analyzer.analyze_all(check_reputation=True)

# Generate reports
reports = analyzer.generate_reports(formats=['json', 'html'])

# Access results
print(f"Found {len(analyzer.report.domain_results)} suspicious domains")
```

## 📁 Project Structure

```
pcap-analyzer/
├── src/
│   ├── core/                 # Core functionality
│   │   ├── analyzer.py      # Main orchestrator
│   │   └── config.py        # Configuration management
│   ├── modules/              # Analysis modules
│   │   ├── header_parser.py
│   │   ├── dhcp_analyzer.py
│   │   ├── domain_scanner.py
│   │   └── http_inspector.py
│   ├── intelligence/         # Threat intelligence APIs
│   │   └── threat_intel.py
│   ├── reporting/            # Report generation
│   │   └── report_generator.py
│   ├── utils/                # Utilities
│   │   ├── logger.py
│   │   ├── colors.py
│   │   └── validators.py
│   └── cli/                  # User interface
│       └── interface.py
├── config/
│   └── config.yaml          # Configuration
├── tests/                    # Test suite
├── docs/                     # Documentation
├── logs/                     # Log files
├── reports/                  # Generated reports
├── .env.example             # Environment template
├── requirements.txt         # Dependencies
├── setup.py                 # Package setup
└── run.py                   # Entry point
```

## 🔧 Configuration

### Environment Variables (.env)
```env
ABUSEIPDB_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here  # Optional
APP_ENV=production
```

### Configuration File (config/config.yaml)
```yaml
analysis:
  suspicious_tlds:
    - .top
    - .tk
    - .ml
  max_workers: 4

threat_intel:
  enabled: true
  providers:
    abuseipdb:
      enabled: true

output:
  formats:
    - console
    - json
    - html
```

## 📊 Reports

### JSON Report
```json
{
  "metadata": {
    "pcap_file": "capture.pcap",
    "analysis_timestamp": "2025-04-30T12:00:00",
    "analyzer_version": "2.0.0"
  },
  "domains": {
    "suspicious_domains": [...],
    "statistics": {...}
  },
  "http": {...},
  "dhcp": {...}
}
```

### HTML Report
Beautiful, interactive HTML reports with:
- Summary statistics
- Threat level indicators
- Color-coded results
- Detailed tables

## 🧪 Testing

```bash
# Run all tests
pytest tests/

# With coverage
pytest tests/ --cov=src --cov-report=html

# Specific test file
pytest tests/unit/test_config.py -v
```

## 📚 Documentation

- **[Installation Guide](docs/INSTALLATION.md)** - Detailed setup instructions
- **[Architecture](docs/ARCHITECTURE.md)** - System design and structure
- **[Migration Guide](docs/MIGRATION_GUIDE.md)** - Upgrading from v1.0

## 🔒 Security

- ✅ API keys stored in environment variables
- ✅ Input validation and sanitization
- ✅ No hardcoded credentials
- ✅ Secure file path validation
- ✅ Rate limiting on API calls

## ⚠️ Limitations

- Focuses on specific suspicious TLDs (.top, .tk, etc.)
- Cannot analyze encrypted HTTPS payload (can analyze metadata)
- Requires active internet for threat intelligence lookups
- Rate limited by external API providers

## 🛣️ Roadmap

### v2.1 (Next Release)
- [ ] Additional threat intelligence sources (VirusTotal, OTX)
- [ ] DNS analysis module
- [ ] TLS/SSL certificate inspection
- [ ] Expanded protocol support

### v3.0 (Future)
- [ ] Web-based dashboard
- [ ] Real-time packet capture
- [ ] Machine learning anomaly detection
- [ ] Database for historical analysis
- [ ] Multi-threaded processing

## 🤝 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure tests pass: `pytest tests/`
5. Submit a pull request

## 📝 License

MIT License - See [LICENSE](LICENSE) for details.

## 👤 Author

**Lavan S**
- GitHub: [@im-Lavan](https://github.com/im-Lavan)
- Project: Cybersecurity Year-End Project (Year 2)

## 🙏 Acknowledgments

- [AbuseIPDB](https://www.abuseipdb.com/) - IP reputation database
- [PyShark](https://github.com/KimiNewt/pyshark) - Packet analysis library
- [Wireshark](https://www.wireshark.org/) - Network protocol analyzer

## 📞 Support

- 📫 Issues: [GitHub Issues](https://github.com/im-Lavan/PCAP-File-Threat-Analyzer/issues)
- 📖 Documentation: [docs/](docs/)
- 💬 Discussions: [GitHub Discussions](https://github.com/im-Lavan/PCAP-File-Threat-Analyzer/discussions)

---

**⚡ Quick Start:**
```bash
git clone https://github.com/im-Lavan/PCAP-File-Threat-Analyzer.git
cd PCAP-File-Threat-Analyzer
pip install -r requirements.txt
cp .env.example .env  # Add your API key
python run.py
```

Made with ❤️ for the cybersecurity community
