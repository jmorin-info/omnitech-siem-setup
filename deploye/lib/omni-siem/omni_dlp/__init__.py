"""OMNI-DLP engine: detection only, read-only toward every source, write-only toward its own GELF input.

Sources: file servers and Microsoft 365, plus (opt-in) the firewall and the endpoint DNS queries for the AI rules.\nPipeline (see docs/dlp/OMNI-DLP-TECHNICAL-DESIGN.md): normalize -> classify -> identity -> correlate.
Standard library only. Nothing in this package can act on a host, an account or a firewall.
"""
__version__ = "1.1.0"
