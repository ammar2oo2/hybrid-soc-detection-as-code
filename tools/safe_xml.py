"""Read XML that comes from outside, without handing the parser the parts its known flaws need.

Python's built-in Expat has open vulnerabilities. Six of the nine high ones need a document type or entities, one a file of many gigabytes.
This refuses both before the parser starts. It is a mitigation, not a fix: the flawed library is still installed.
"""
import bz2
import re
import xml.etree.ElementTree as ET  # noqa: S405 - this module is the one guarded way to it
from pathlib import Path

LIMIT = 300 << 20  # bytes. Ubuntu's notices were 65 MB in December 2026


def parse(data: bytes, limit: int = LIMIT) -> ET.Element:
    if len(data) > limit:
        raise ValueError(f"the XML file is larger than {limit >> 20} MB")
    data.decode("utf-8")  # another encoding could hide the text searched for below. Raises a ValueError
    if b"\0" in data:  # UTF-16 without a mark is valid UTF-8 too, and Expat would recognize it by itself
        raise ValueError("the XML file is not plain UTF-8 text")
    head = re.match(rb"(?:\xef\xbb\xbf)?\s*<\?xml[^>]*>", data)
    named = re.search(rb"encoding\s*=\s*[\"']([^\"']*)", head.group()) if head else None
    if named and named.group(1).lower() not in (b"utf-8", b"us-ascii"):
        raise ValueError("the XML file names an encoding other than UTF-8")
    if re.search(rb"<!(?!--|\[CDATA\[)", data):
        raise ValueError("the XML file has a document type or entities, which we never need")
    return ET.fromstring(data)  # noqa: S314 - checked above


def unpack(path: Path, limit: int = LIMIT) -> bytes:
    """A small bz2 file can grow without end, so stop at the limit."""
    unpacker = bz2.BZ2Decompressor()
    out = unpacker.decompress(path.read_bytes(), limit + 1)
    if len(out) > limit:
        raise ValueError(f"the file unpacks to more than {limit >> 20} MB")
    if not unpacker.eof or unpacker.unused_data:
        raise ValueError("the packed file is cut short or has something attached")
    return out
