
import re
import io
import zipfile
import socket
import ssl
import http.client
import ipaddress

from urllib.parse import urlsplit
from flask import Blueprint, request, jsonify

bp = Blueprint("analyzer", __name__)


def finding(title, severity, location, fix):
    return {
        "title": title,
        "severity": severity,
        "location": location,
        "fix": fix
    }


RULES = [
    (
        "Possible hardcoded credential",
        "High",
        r"""(?i)\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*["'][^"'\n]{8,}["']""",
        "Store credentials in environment variables and rotate exposed secrets."
    ),
    (
        "Potential SQL injection",
        "High",
        r"""(?i)\b(?:execute|query)\s*\(\s*(?:f["']|[^\n]{0,120}["']\s*\+)""",
        "Use parameterized SQL queries."
    ),
    (
        "Potential XSS vulnerability",
        "Medium",
        r"(?i)\b(?:innerHTML\s*=|document\.write\s*\()",
        "Use textContent or sanitize untrusted input."
    ),
    (
        "Unsafe dynamic code execution",
        "High",
        r"\b(?:eval|exec)\s*\(",
        "Avoid executing untrusted strings as code."
    ),
    (
        "Debug mode enabled",
        "Medium",
        r"(?i)\bdebug\s*=\s*true\b",
        "Disable debug mode in production."
    ),
    (
        "Insecure HTTP resource",
        "Low",
        r"""(?i)(?:src|href|action)\s*=\s*["']http://""",
        "Use HTTPS resources."
    )
]


@bp.post("/api/website/upload")
def upload():

    file = request.files.get("website")

    if not file or not file.filename.lower().endswith(".zip"):
        return jsonify(error="Please select a ZIP file."), 400

    data = file.stream.read(10 * 1024 * 1024 + 1)

    if len(data) > 10 * 1024 * 1024:
        return jsonify(error="Maximum ZIP size is 10 MB."), 400

    results = []
    scanned = 0
    skipped = 0

    extensions = (
        ".html", ".htm", ".js", ".jsx",
        ".ts", ".tsx", ".py", ".php",
        ".java", ".cs", ".json",
        ".yaml", ".yml", ".env"
    )

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:

            entries = archive.infolist()

            if (
                len(entries) > 2000
                or sum(x.file_size for x in entries) > 50 * 1024 * 1024
            ):
                raise ValueError("Archive too large")

            for item in entries:

                if item.is_dir():
                    continue

                if (
                    item.file_size > 512 * 1024
                    or not item.filename.lower().endswith(extensions)
                    or any(
                        part in item.filename.split("/")
                        for part in (
                            "node_modules", ".git",
                            ".venv", "vendor"
                        )
                    )
                ):
                    skipped += 1
                    continue

                with archive.open(item) as source:
                    content = source.read(
                        512 * 1024 + 1
                    ).decode("utf-8", errors="replace")

                scanned += 1

                for title, severity, pattern, fix in RULES:

                    for index, match in enumerate(
                        re.finditer(pattern, content)
                    ):
                        if index >= 5 or len(results) >= 200:
                            break

                        line = content.count(
                            "\n", 0, match.start()
                        ) + 1

                        results.append(
                            finding(
                                title,
                                severity,
                                f"{item.filename}:{line}",
                                fix
                            )
                        )

        return jsonify(
            findings=results,
            summary=(
                f"{scanned} files analyzed. "
                f"{skipped} files skipped. "
                "Potential risks require manual verification."
            )
        )

    except (
        ValueError, RuntimeError,
        zipfile.BadZipFile,
        NotImplementedError, OSError
    ):
        return jsonify(
            error="Invalid or oversized ZIP archive."
        ), 400


class PinnedHTTPS(http.client.HTTPSConnection):

    def __init__(self, host, ip):
        super().__init__(
            host,
            timeout=6,
            context=ssl.create_default_context()
        )
        self.ip = ip

    def connect(self):
        self.sock = self._context.wrap_socket(
            socket.create_connection(
                (self.ip, 443), self.timeout
            ),
            server_hostname=self.host
        )


@bp.post("/api/website/url")
def urlcheck():

    data = request.get_json(silent=True) or {}

    if data.get("authorized") is not True:
        return jsonify(
            error="Please confirm authorization."
        ), 400

    connection = None

    try:
        url = urlsplit(str(data.get("url", "")))

        if (
            url.scheme != "https"
            or not url.hostname
            or url.username
            or url.password
            or url.port not in (None, 443)
        ):
            raise ValueError()

        host = url.hostname.encode("idna").decode("ascii")

        ips = {
            entry[4][0]
            for entry in socket.getaddrinfo(
                host, 443, type=socket.SOCK_STREAM
            )
        }

        if not ips or any(
            not ipaddress.ip_address(ip).is_global
            or ipaddress.ip_address(ip).is_multicast
            for ip in ips
        ):
            raise ValueError()

        connection = PinnedHTTPS(host, sorted(ips)[0])

        connection.request(
            "GET",
            url.path or "/",
            headers={
                "User-Agent": "TwinShield-Educational-Check/1.0",
                "Accept": "text/html"
            }
        )

        response = connection.getresponse()
        headers = response.headers
        body = response.read(262144).decode(
            "utf-8", errors="replace"
        )

        results = []

        security_headers = {
            "Strict-Transport-Security":
                "Configure HSTS after verifying HTTPS readiness.",
            "Content-Security-Policy":
                "Configure a restrictive content security policy.",
            "X-Content-Type-Options":
                "Set X-Content-Type-Options to nosniff.",
            "Referrer-Policy":
                "Configure an appropriate referrer policy."
        }

        for header, fix in security_headers.items():

            if not headers.get(header):
                results.append(
                    finding(
                        f"Missing {header}",
                        "Medium",
                        host,
                        fix
                    )
                )

        if (
            not headers.get("X-Frame-Options")
            and "frame-ancestors" not in headers.get(
                "Content-Security-Policy", ""
            ).lower()
        ):
            results.append(
                finding(
                    "Missing explicit framing protection",
                    "Medium",
                    host,
                    "Configure CSP frame-ancestors or X-Frame-Options."
                )
            )

        for cookie in headers.get_all("Set-Cookie", []):

            for flag in ("secure", "httponly", "samesite"):

                if not re.search(
                    r";\s*" + flag + r"(?:\s*=|\s*;|\s*$)",
                    cookie,
                    re.I
                ):
                    results.append(
                        finding(
                            f"Cookie missing {flag}",
                            "Low",
                            host,
                            "Review cookie security settings."
                        )
                    )

        if re.search(RULES[-1][2], body):
            results.append(
                finding(
                    "Insecure HTTP resource",
                    "Low",
                    host,
                    "Use HTTPS resources."
                )
            )

        return jsonify(
            findings=results,
            summary=(
                "HTTPS certificate verified. "
                f"HTTP status: {response.status}. "
                "One response inspected. "
                "No exploit tests performed."
            )
        )

    except ssl.SSLCertVerificationError:

        return jsonify(
            findings=[
                finding(
                    "SSL certificate verification failed",
                    "High",
                    "HTTPS",
                    "Review certificate validity and hostname."
                )
            ],
            summary="Certificate verification failed."
        )

    except (
        ValueError, OSError,
        http.client.HTTPException, UnicodeError
    ):

        return jsonify(
            error=(
                "Enter a reachable public HTTPS website. "
                "Private addresses are not supported."
            )
        ), 400

    finally:

        if connection:
            connection.close()
