"""Minimal bootstrap tests verifying package installation and version."""

import chronoforensics


def test_package_import_and_version() -> None:
    """Verify chronoforensics imports cleanly and exposes __version__."""
    assert hasattr(chronoforensics, "__version__")
    assert chronoforensics.__version__ == "0.1.0"
