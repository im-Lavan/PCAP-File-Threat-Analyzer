# Installation Guide

## Prerequisites

- Python 3.8 or higher
- tshark (Wireshark command-line tool)
- pip (Python package manager)

## System Requirements

### Linux (Ubuntu/Debian)
```bash
sudo apt update
sudo apt install python3 python3-pip tshark
```

### macOS
```bash
brew install python wireshark
```

### Windows
1. Install Python from [python.org](https://python.org)
2. Install Wireshark from [wireshark.org](https://wireshark.org)
3. Add Wireshark to your PATH

## Installation Steps

### 1. Clone the Repository
```bash
git clone https://github.com/im-Lavan/PCAP-File-Threat-Analyzer.git
cd PCAP-File-Threat-Analyzer
```

### 2. Create Virtual Environment (Recommended)
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
```bash
# Copy the example environment file
cp .env.example .env

# Edit .env and add your API keys
nano .env  # or use your preferred editor
```

Required API keys:
- **AbuseIPDB**: Get from [abuseipdb.com/api](https://www.abuseipdb.com/api)

### 5. Verify Installation
```bash
python run.py
```

## Alternative: Install as Package

For system-wide installation:
```bash
pip install -e .
```

Then run from anywhere:
```bash
pcap-analyzer
```

## Troubleshooting

### PyShark Issues
If you get "tshark not found" error:
```bash
# Find tshark location
which tshark  # Linux/Mac
where tshark  # Windows

# Add to your shell configuration (.bashrc, .zshrc, etc.)
export PATH="/path/to/wireshark:$PATH"
```

### Permission Issues
If you can't capture packets:
```bash
# Linux: Add user to wireshark group
sudo usermod -a -G wireshark $USER
# Log out and back in
```

### Module Import Errors
Make sure you're in the project directory and virtual environment is activated:
```bash
cd PCAP-File-Threat-Analyzer
source venv/bin/activate  # if using venv
python run.py
```

## Next Steps

After installation, see [USER_GUIDE.md](USER_GUIDE.md) for usage instructions.
