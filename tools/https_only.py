"""Downloads for the project's tools: encrypted all the way, never redirected to plain http, and never larger than expected."""
import re
import ssl
import urllib.request
from pathlib import Path


class Refused(RuntimeError):
    """The address, a redirect or the size is not acceptable. Nothing is kept."""


class HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Python follows a redirect from https to http by itself. This one refuses before connecting."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise Refused("a download was redirected away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def compromised(authorities: list[dict]) -> list[str]:
    """Trusted authorities of the eMudhra group, whose keys leaked in 2026 (CVE-2026-115557). Python before 3.13.18 does not refuse them itself."""
    names = [" ".join(v for part in a.get("subject", ()) for _, v in part) for a in authorities]
    return [n for n in names if re.search(r"emudhra|emsign", n, re.I)]


OPENER = urllib.request.build_opener(HttpsRedirects)


def download(url: str, dest: Path, limit: int = 2 << 30, opener=OPENER) -> None:
    """Save url to dest. The limit stops an endless answer from filling the disk."""
    if not url.startswith("https://"):
        raise Refused("only https sources are allowed")
    if compromised(ssl.create_default_context().get_ca_certs()):
        raise Refused("this computer trusts a certificate authority whose keys leaked, so https proves nothing")
    size = 0
    try:
        with opener.open(url, timeout=60) as r, dest.open("wb") as f:
            while chunk := r.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise Refused(f"the answer is larger than {limit >> 20} MB")
                f.write(chunk)
            promised = r.headers.get("Content-Length")
        if promised and int(promised) != size:
            raise Refused(f"the answer stopped early: {size} of {promised} bytes")
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
