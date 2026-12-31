"""Product name and version."""

from importlib import metadata

NAME = 'vulndex'
# Used only when running from a source tree. A packaging test compares it with pyproject.toml.
FALLBACK_VERSION = '1.3.0'


def tool_version() -> str:
    try:
        return metadata.version(NAME)
    except metadata.PackageNotFoundError:
        return FALLBACK_VERSION
