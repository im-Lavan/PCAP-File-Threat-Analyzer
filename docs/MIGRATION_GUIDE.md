# Migration Guide: v1.0 to v2.0

This guide helps you transition from the old monolithic `Main.py` to the new modular architecture.

## What Changed?

### Architecture
- **Old**: Single 623-line `Main.py` file
- **New**: Modular structure with separate concerns

### Key Improvements
1. ✅ Professional project structure
2. ✅ Configuration management with `.env` files
3. ✅ Secure API key storage
4. ✅ Proper error handling and logging
5. ✅ Multiple report formats (JSON, HTML)
6. ✅ Extensible architecture
7. ✅ Unit testing support
8. ✅ Better documentation

## File Mapping

### Old Structure
```
├── Main.py              # Everything in one file
└── README.md
```

### New Structure
```
├── src/
│   ├── core/            # Orchestration
│   ├── modules/         # Analysis logic
│   ├── intelligence/    # Threat intel
│   ├── reporting/       # Reports
│   ├── utils/           # Utilities
│   └── cli/             # Interface
├── config/              # Configuration
├── tests/               # Tests
├── docs/                # Documentation
└── run.py               # Entry point
```

## API Changes

### Running the Analyzer

**Old Way:**
```bash
python Main.py
```

**New Way:**
```bash
python run.py
# or after installation:
pcap-analyzer
```

### Programmatic Usage

**Old Way:**
```python
# Everything was procedural
select_file()
read_pcap_header(file_path)
option_dhcp(file_path)
find_suspect_websites(file_path)
http_details(file_path)
```

**New Way:**
```python
from src.core.analyzer import PCAPAnalyzer

# Initialize analyzer
analyzer = PCAPAnalyzer("path/to/file.pcap")

# Run specific analysis
analyzer.analyze_header()
analyzer.analyze_dhcp()
analyzer.analyze_domains()
analyzer.analyze_http()

# Or run everything
analyzer.analyze_all()

# Generate reports
analyzer.generate_reports(formats=['json', 'html'])
```

## Configuration

### API Keys

**Old Way:**
```python
# Hardcoded in Main.py line 339
API_KEY = "532fe8dac095a9c0b49e41b72adc5ce41e2e5946..."
```

**New Way:**
```bash
# In .env file
ABUSEIPDB_API_KEY=your_key_here
```

### Settings

**Old Way:**
- Hardcoded values throughout the code
- No easy way to change settings

**New Way:**
```yaml
# config/config.yaml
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
```

## Function Mapping

### Header Analysis

**Old:**
```python
def read_pcap_header(file_path):
    with open(file_path, 'rb') as f:
        # Direct file operations
```

**New:**
```python
from src.modules.header_parser import PCAPHeader

parser = PCAPHeader(file_path)
header_info = parser.parse()
summary = parser.get_summary()
```

### DHCP Analysis

**Old:**
```python
def option_dhcp(file_path):
    capture = pyshark.FileCapture(file_path, display_filter="dhcp")
    # Manual packet processing
```

**New:**
```python
from src.modules.dhcp_analyzer import DHCPAnalyzer

analyzer = DHCPAnalyzer(file_path)
packets = analyzer.analyze()
statistics = analyzer.get_statistics()
```

### Domain Scanning

**Old:**
```python
def find_suspect_websites(file_path):
    with open(file_path, "rb") as f:
        data = f.read()
    # Pattern matching
    for domain in final_Domain:
        # Manual analysis
```

**New:**
```python
from src.modules.domain_scanner import DomainScanner

scanner = DomainScanner(file_path)
domains = scanner.scan()
scanner.resolve_all()
statistics = scanner.get_statistics()
```

### Threat Intelligence

**Old:**
```python
def check_ip_abuse(ip):
    API_KEY = "hardcoded_key"
    url = "https://api.abuseipdb.com/api/v2/check"
    # Direct API call
```

**New:**
```python
from src.intelligence.threat_intel import ThreatIntelligenceManager

threat_intel = ThreatIntelligenceManager()
reputation = threat_intel.check_ip("1.2.3.4")
print(reputation.to_dict())
```

## Data Structures

### Old Way (Loose dictionaries)
```python
domain_info = {"domain": domain, "ip": "Unknown", "ip_data": None}
```

### New Way (Structured classes)
```python
from src.modules.domain_scanner import SuspiciousDomain

domain = SuspiciousDomain("example.top")
domain.analyze_characteristics()
domain.resolve_ip()
data = domain.to_dict()  # Convert to dictionary when needed
```

## Reports

### Old Way
- Console output only
- No persistent reports

### New Way
```python
# Multiple formats
analyzer.generate_reports(formats=['json', 'html', 'console'])

# Output:
# reports/pcap_analysis_20250430_123456.json
# reports/pcap_analysis_20250430_123456.html
```

## Colors

### Old Way
```python
class Colors:
    RED = '\033[31m'
    # Used directly in print statements
print(f"{Colors.RED}Error{Colors.ENDC}")
```

### New Way
```python
from src.utils.colors import Colors

# Same ANSI codes, but with helper methods
print(Colors.error("Error message"))
print(Colors.success("Success message"))
print(Colors.warning("Warning message"))
```

## Logging

### Old Way
- No logging
- Only print statements

### New Way
```python
from src.utils.logger import get_logger

logger = get_logger(__name__)
logger.info("Analysis started")
logger.error("Error occurred", exc_info=True)

# Logs saved to: logs/pcap_analyzer.log
```

## Testing

### Old Way
- No tests
- Manual verification only

### New Way
```bash
# Run tests
pytest tests/

# With coverage
pytest tests/ --cov=src

# Specific test
pytest tests/unit/test_config.py -v
```

## Backward Compatibility

The old `Main.py` still works but is **deprecated**. It will be removed in v3.0.

### Using Old Version
```bash
# Still works for now
python Main.py
```

### Recommended Migration Path
1. Install new dependencies: `pip install -r requirements.txt`
2. Set up `.env` file with API keys
3. Test new version: `python run.py`
4. Verify functionality matches
5. Remove old `Main.py` (after confirming)

## Troubleshooting

### Import Errors
```python
# Old import (won't work)
from Main import check_ip_abuse

# New import
from src.intelligence.threat_intel import ThreatIntelligenceManager
```

### Missing API Keys
```
Error: API key not found in environment variable 'ABUSEIPDB_API_KEY'
```
**Solution**: Create `.env` file with your API key

### Configuration Not Found
```
Warning: Config file not found. Using defaults.
```
**Solution**: The tool works with defaults. Customize `config/config.yaml` if needed.

## Need Help?

1. Check [INSTALLATION.md](INSTALLATION.md) for setup instructions
2. See [ARCHITECTURE.md](ARCHITECTURE.md) for system design
3. Read [docs/](.) for detailed documentation
4. Open an issue on GitHub

## Benefits of Migrating

1. **Maintainability**: Easier to modify and extend
2. **Security**: No hardcoded secrets
3. **Testability**: Unit tests ensure quality
4. **Professional**: Industry-standard structure
5. **Features**: JSON/HTML reports, better logging
6. **Performance**: Optimized and extensible
7. **Documentation**: Comprehensive guides
