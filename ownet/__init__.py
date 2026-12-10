"""Ownet: dual-stack IP ownership database with a compact binary package."""

__version__ = "1.0.0"

from .format import (
    MAGIC,
    Package,
    PackageError,
    load_package,
    build_file,
    cidr_text,
    parse_ip,
)

__all__ = [
    "__version__",
    "MAGIC",
    "Package",
    "PackageError",
    "load_package",
    "build_file",
    "cidr_text",
    "parse_ip",
]
