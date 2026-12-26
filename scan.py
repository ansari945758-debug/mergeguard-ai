"""Documented entry point: python3 scan.py [path ...] [--json]"""
import sys
from scanner import main

if __name__ == "__main__":
    sys.exit(main())
