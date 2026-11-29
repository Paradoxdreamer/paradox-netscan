#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Paradox NetScan v5.0 — professional network discovery interface."""

from __future__ import annotations

import argparse

from paradox.ui import APP_VERSION, main


def cli() -> None:
    parser = argparse.ArgumentParser(
        prog="paradox-netscan",
        description="Professional interface for authorized network discovery and service assessment.",
    )
    parser.add_argument("--version", action="version", version=f"Paradox NetScan {APP_VERSION}")
    parser.parse_args()
    main()


if __name__ == "__main__":
    cli()
