"""Small, passive website security checks."""

from .audit import audit_site, normalize_target

__all__ = ["audit_site", "normalize_target"]
