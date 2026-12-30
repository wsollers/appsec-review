"""File names that are not UTF-8. A target may use any bytes in them; records and prompts can't."""
from __future__ import annotations


#: Starts a path that is not UTF-8. No path relative to a target begins with a slash, so it never equals a real path.
ESCAPED_PATH = "//bytes/"


def decode_path(raw: bytes) -> str:
    """A path as text that can be stored; one that is not UTF-8 becomes ``ESCAPED_PATH`` and its escaped bytes."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ESCAPED_PATH + raw.replace(b"\\", b"\\\\").decode("utf-8", "backslashreplace")


def storable_path(path: str) -> str:
    """The same for a path that Python read from the file system or an archive."""
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        pass
    else:
        return path
    try:
        return decode_path(path.encode("utf-8", "surrogateescape"))
    except UnicodeEncodeError:
        return ESCAPED_PATH + path.replace("\\", "\\\\").encode("utf-8", "backslashreplace").decode("utf-8")


__all__ = ["ESCAPED_PATH", "decode_path", "storable_path"]
