"""OMNI-DLP engine: detection only, read-only toward every source, write-only toward its own GELF input.

Pipeline (see docs/dlp/OMNI-DLP-TECHNICAL-DESIGN.md): normalize -> classify -> identity -> correlate.
Standard library only. Nothing in this package can act on a host, an account or a firewall.
"""
__version__ = "1.0.0"
