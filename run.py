#!/usr/bin/env python3
"""
Main entry point for PCAP File Threat Analyzer.
Run this file to start the application.
"""

import sys
from pathlib import Path

# Add src directory to Python path
src_path = Path(__file__).parent / "src"
sys.path.insert(0, str(src_path))

from src.cli.interface import main

if __name__ == "__main__":
    main()
