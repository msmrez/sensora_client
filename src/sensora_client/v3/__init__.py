"""Buys sensor readings, for a person at the command line or for an AI agent. See README.md in this folder."""
from .client import Client, OverLimit

__all__ = ["Client", "OverLimit"]
