# Architecture Documentation

## Overview

The PCAP File Threat Analyzer follows a modular architecture with clear separation of concerns. The system is organized into distinct layers, each responsible for specific functionality.

## Project Structure

```
pcap-analyzer/
├── src/                          # Source code
│   ├── core/                     # Core functionality
│   │   ├── analyzer.py          # Main orchestrator
│   │   └── config.py            # Configuration management
│   ├── modules/                  # Analysis modules
│   │   ├── header_parser.py     # PCAP header analysis
│   │   ├── dhcp_analyzer.py     # DHCP packet analysis
│   │   ├── domain_scanner.py    # Suspicious domain detection
│   │   └── http_inspector.py    # HTTP traffic analysis
│   ├── intelligence/             # Threat intelligence
│   │   └── threat_intel.py      # API integrations
│   ├── reporting/                # Report generation
│   │   └── report_generator.py  # Multi-format reports
│   ├── utils/                    # Utilities
│   │   ├── logger.py            # Logging setup
│   │   ├── colors.py            # Terminal colors
│   │   └── validators.py        # Input validation
│   └── cli/                      # Command-line interface
│       └── interface.py         # User interface
├── config/                       # Configuration files
│   └── config.yaml              # Main configuration
├── tests/                        # Test suite
├── logs/                         # Log files
└── reports/                      # Generated reports
```

## Architecture Layers

### 1. Core Layer (`src/core/`)

**Purpose**: Central orchestration and configuration management

**Components**:
- `analyzer.py`: Main PCAPAnalyzer class that coordinates all analysis modules
- `config.py`: Configuration loader with environment variable support

**Design Pattern**: Facade pattern - provides simplified interface to complex subsystems

### 2. Analysis Modules (`src/modules/`)

**Purpose**: Specialized analysis for different protocols and detection methods

**Modules**:
- **Header Parser**: Validates PCAP file format and extracts metadata
- **DHCP Analyzer**: Identifies network configuration activity
- **Domain Scanner**: Detects suspicious domains using pattern matching
- **HTTP Inspector**: Analyzes web traffic and search engine usage

**Design Pattern**: Strategy pattern - interchangeable analysis algorithms

### 3. Intelligence Layer (`src/intelligence/`)

**Purpose**: External threat intelligence integration

**Components**:
- `ThreatIntelligenceManager`: Coordinates multiple TI providers
- `AbuseIPDBChecker`: Queries AbuseIPDB API
- `IPReputation`: Data model for reputation information

**Design Pattern**: Adapter pattern - unified interface for different TI sources

### 4. Reporting Layer (`src/reporting/`)

**Purpose**: Multi-format report generation

**Capabilities**:
- JSON for automation
- HTML for human-readable reports
- Console summaries

**Design Pattern**: Builder pattern - constructs complex report objects

### 5. Utilities Layer (`src/utils/`)

**Purpose**: Cross-cutting concerns

**Utilities**:
- **Logger**: Centralized logging with file and console handlers
- **Colors**: Terminal color formatting
- **Validators**: Input sanitization and security checks

### 6. Interface Layer (`src/cli/`)

**Purpose**: User interaction

**Features**:
- Interactive menu system
- File selection dialog
- Real-time analysis feedback
- Report generation prompts

## Data Flow

```
┌─────────────┐
│   User      │
└──────┬──────┘
       │ selects file
       ▼
┌─────────────────┐
│  CLI Interface  │
└────────┬────────┘
         │ initializes
         ▼
┌──────────────────┐
│  PCAPAnalyzer    │◄────┐
└────────┬─────────┘     │
         │ orchestrates  │
         ▼               │
┌─────────────────────┐  │
│  Analysis Modules   │  │
│  ├─ Header Parser   │  │
│  ├─ DHCP Analyzer   │  │
│  ├─ Domain Scanner  │──┤ queries
│  └─ HTTP Inspector  │  │
└─────────────────────┘  │
                         │
         ┌───────────────┘
         ▼
┌──────────────────────┐
│ Threat Intelligence  │
│ (AbuseIPDB, etc.)    │
└──────────┬───────────┘
           │ returns data
           ▼
┌──────────────────────┐
│  Report Generator    │
│  ├─ JSON             │
│  ├─ HTML             │
│  └─ Console          │
└──────────────────────┘
```

## Design Principles

### 1. Separation of Concerns
Each module has a single, well-defined responsibility.

### 2. Dependency Injection
Configuration and dependencies are injected, not hardcoded.

### 3. Open/Closed Principle
Easy to add new analysis modules without modifying existing code.

### 4. DRY (Don't Repeat Yourself)
Common functionality centralized in utilities.

### 5. Error Handling
Graceful degradation - one module failure doesn't crash the entire system.

## Key Classes

### PCAPAnalyzer
**Responsibility**: Orchestrate all analysis operations

**Key Methods**:
- `analyze_header()`: Parse PCAP header
- `analyze_dhcp()`: Analyze DHCP packets
- `analyze_domains()`: Scan for suspicious domains
- `analyze_http()`: Inspect HTTP traffic
- `analyze_all()`: Run complete analysis
- `generate_reports()`: Create output reports

### Config
**Responsibility**: Manage configuration from YAML and environment

**Features**:
- Dot notation access (`config.get('threat_intel.enabled')`)
- Environment variable resolution
- API key management
- Default value fallbacks

### ThreatIntelligenceManager
**Responsibility**: Coordinate threat intelligence lookups

**Features**:
- Provider abstraction
- Rate limiting
- Caching (via decorator)
- Batch queries

## Extension Points

### Adding New Analysis Module

1. Create new file in `src/modules/`
2. Implement analysis class with standard interface
3. Add module initialization in `PCAPAnalyzer`
4. Update CLI to expose new functionality

### Adding New TI Provider

1. Create checker class in `src/intelligence/`
2. Implement `check_ip()` method returning `IPReputation`
3. Register in `ThreatIntelligenceManager._initialize_providers()`
4. Add configuration in `config.yaml`

### Adding New Report Format

1. Add method in `ReportGenerator`
2. Follow naming convention: `generate_{format}()`
3. Update configuration options
4. Add CLI prompt for new format

## Security Considerations

1. **Input Validation**: All file paths and user inputs validated
2. **API Key Protection**: Keys stored in environment variables
3. **Sanitization**: Inputs sanitized to prevent injection
4. **Error Messages**: Avoid leaking sensitive information
5. **Logging**: Sensitive data not logged

## Performance Optimizations

1. **Lazy Loading**: PyShark packets loaded on-demand
2. **Caching**: LRU cache for API responses
3. **Streaming**: Large files processed in chunks
4. **Rate Limiting**: Prevents API throttling

## Future Enhancements

1. **Async I/O**: Parallel API calls with asyncio
2. **Database**: Store historical analysis results
3. **Web UI**: Flask/FastAPI web interface
4. **Real-time**: Live packet capture analysis
5. **ML Models**: Anomaly detection with scikit-learn
