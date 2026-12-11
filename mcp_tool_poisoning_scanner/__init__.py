"""MCP Tool Poisoning Scanner: Unicode tag, injection, shadowing, and annotation auditor."""
from .core import (
    FindingSeverity,
    McpToolScanner,
    PoisoningFinding,
    ScannerPolicy,
    ToolScanReport,
    ToolScanResult,
    decode_unicode_tags,
)

__version__ = "0.1.0"
__all__ = [
    "FindingSeverity",
    "McpToolScanner",
    "PoisoningFinding",
    "ScannerPolicy",
    "ToolScanReport",
    "ToolScanResult",
    "decode_unicode_tags",
]
