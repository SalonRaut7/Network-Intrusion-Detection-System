#!/usr/bin/env python3
"""
reset_database.py — Delete and recreate the NIDS SQLite database.

Usage:
    python scripts/reset_database.py
"""

import os
import sys

# Ensure the project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import DATABASE_PATH
from database.db import init_sync_db


def main() -> None:
    # Remove existing database file
    if os.path.exists(DATABASE_PATH):
        os.remove(DATABASE_PATH)
        print("[IDS] Previous logs removed")
    else:
        print("[IDS] No existing database found — creating fresh")

    # Recreate tables
    init_sync_db()
    print("[IDS] Database recreated successfully")


if __name__ == "__main__":
    main()
