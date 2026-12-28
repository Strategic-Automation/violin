"""Optional runtime adapters for external Hermes integrations."""

from .delegation_provider import register_violin_delegation_provider

__all__ = ["register_violin_delegation_provider"]
