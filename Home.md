Welcome to the -Web-Security-Misconfiguration-Scanner wiki!#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WebSecScan - Web Security Misconfiguration Scanner
==================================================

A dependency-free (Python 3.8+, standard library only) scanner that audits a web
site for common *misconfigurations*:

  transport   HTTP -> HTTPS redirect, HTTPS -> HTTP downgrades
  tls         Certificate validity / expiry, legacy TLS 1.0 / 1.1 support
  headers     Missing or weak security headers (HSTS, CSP, X-Frame-Options, ...)
  cookies     Session cookies lacking Secure / HttpOnly / SameSite
  disclosure  Server / framework / version leakage (headers, meta tags, banners)
  cors        Reflected origins, "null" origin, wildcard + credentials
  methods     TRACE, WebDAV and other risky HTTP methods
  html        Mixed content, missing SRI, password forms over HTTP, secrets in page
  errors      Verbose error pages, stack traces, framework debug modes
  files       ~150 exposed files/endpoints: VCS metadata, .env, backups, debug pages
  dirlist     Directory listing (Apache, nginx, IIS, Tomcat, Jetty, http.server ...)

The scanner is NON-INTRUSIVE: it only sends GET / HEAD-style reads, OPTIONS and a
TRACE probe. No exploitation, no fuzzing payloads, no brute forcing. Secret values
found in exposed files are never printed - evidence is redacted.

USE ONLY AGAINST SYSTEMS YOU OWN OR HAVE EXPLICIT WRITTEN PERMISSION TO TEST.

Examples
--------
  python websecscan.py https://example.com
  python websecscan.py example.com --html report.html --json report.json
  python websecscan.py -l targets.txt --fail-on HIGH          # CI gate
  python websecscan.py http://localhost:8080 --only headers,files,dirlist
  python websecscan.py https://staging.local -k -H "Authorization: Bearer XYZ"

Exit codes: 0 = done, 1 = usage / connection error, 2 = findings >= --fail-on
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import html as htmllib
import ipaddress
import json
import os
import posixpath
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

__version__ = "1.0.0"
DEFAULT_UA = "WebSecScan/%s (authorized security assessment)" % __version__

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3, "INFO": 0}

MODULES = [
    ("transport", "HTTPS enforcement and redirects"),
    ("tls", "TLS certificate and protocol versions"),
    ("headers", "Security headers"),
    ("cookies", "Cookie attributes"),
    ("disclosure", "Server and technology information leakage"),
    ("cors", "CORS policy"),
    ("methods", "HTTP methods"),
    ("html", "HTML content (mixed content, SRI, forms, embedded secrets)"),
    ("errors", "Verbose error pages and debug modes"),
    ("files", "Exposed sensitive files and endpoints"),
    ("dirlist", "Directory listing"),
]
MODULE_KEYS = [k for k, _ in MODULES]

# --------------------------------------------------------------------------- #
# Console colours
# --------------------------------------------------------------------------- #
class C:
    enabled = True
    CODES = {
        "CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m",
        "LOW": "\033[1;36m", "INFO": "\033[2;37m", "OK": "\033[32m",
        "DIM": "\033[2m", "BOLD": "\033[1m", "RESET": "\033[0m",
    }

    @classmethod
    def p(cls, key: str, text: str) -> str:
        if not cls.enabled:
            return text
        return "%s%s%s" % (cls.CODES[key], text, cls.CODES["RESET"])


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    url: str = ""
    evidence: str = ""


@dataclass
class Response:
    url: str
    status: int = 0
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    error: str = ""
    elapsed: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status != 0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return default

    def header_all(self, name: str) -> List[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]


@dataclass
class ScanResult:
    target: str
    final_url: str = ""
    started: str = ""
    duration: float = 0.0
    requests: int = 0
    score: int = 100
    grade: str = "A"
    findings: List[Finding] = field(default_factory=list)
    passed: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def rnd(n: int = 12) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


_SECRET_KV = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|auth)[\w.-]*\s*(?:[=:]|\bis\b|\bwas\b)\s*)([^\s,;]+)")
_URL_CRED = re.compile(r"(?i)(\w+://)[^/\s:@]+:[^@\s]+@")


def redact(s: str, limit: int = 110) -> str:
    """Return a safe, single-line snippet with credentials masked."""
    s = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*", "[PRIVATE KEY REDACTED]", s)
    s = _URL_CRED.sub(lambda m: m.group(1) + "[REDACTED]@", s)
    s = _SECRET_KV.sub(lambda m: m.group(1) + "[REDACTED]", s)
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\xff]", ".", s)
    lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
    return (lines[0] if lines else "")[:limit]


def describe_error(e: BaseException) -> str:
    reason = getattr(e, "reason", None)
    return str(reason if reason is not None else e)


def host_is_local(host: Optional[str]) -> bool:
    if not host:
        return False
    h = host.lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
        return bool(addrs) and all(a.is_loopback or a.is_private or a.is_link_local for a in addrs)
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# HTTP client (no redirects followed automatically, never raises)
# --------------------------------------------------------------------------- #
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class HTTPClient:
    def __init__(self, timeout: float = 10.0, verify: bool = True, user_agent: str = DEFAULT_UA,
                 delay: float = 0.0, headers: Optional[Dict[str, str]] = None):
        self.timeout = timeout
        self.delay = delay
        self.user_agent = user_agent
        self.extra_headers = headers or {}
        self.request_count = 0
        self._lock = threading.Lock()
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def request(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
                max_body: int = 262144) -> Response:
        if self.delay:
            time.sleep(self.delay)
        with self._lock:
            self.request_count += 1
        hdrs = {"User-Agent": self.user_agent, "Accept": "*/*", "Accept-Encoding": "identity"}
        hdrs.update(self.extra_headers)
        hdrs.update(headers or {})
        start = time.monotonic()
        try:
            req = urllib.request.Request(url, method=method, headers=hdrs)
            with self._opener.open(req, timeout=self.timeout) as r:
                body = r.read(max_body)
                return Response(url, r.getcode(), list(r.headers.items()), self._gunzip(body, r.headers),
                                "", time.monotonic() - start)
        except urllib.error.HTTPError as e:   # 3xx (redirects), 4xx, 5xx
            try:
                body = e.read(max_body)
            except Exception:
                body = b""
            hdr = list(e.headers.items()) if e.headers else []
            return Response(url, e.code, hdr, self._gunzip(body, e.headers), "", time.monotonic() - start)
        except Exception as e:                # network / TLS / protocol errors
            return Response(url, 0, [], b"", describe_error(e), time.monotonic() - start)

    @staticmethod
    def _gunzip(body: bytes, headers) -> bytes:
        try:
            if headers and "gzip" in (headers.get("Content-Encoding") or "").lower():
                return zlib.decompress(body, 16 + zlib.MAX_WBITS)
        except Exception:
            pass
        return body


# --------------------------------------------------------------------------- #
# HTML parsing
# --------------------------------------------------------------------------- #
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: List[Dict[str, str]] = []
        self.links: List[Dict[str, str]] = []
        self.iframes: List[Dict[str, str]] = []
        self.imgs: List[Dict[str, str]] = []
        self.forms: List[Dict] = []
        self.meta: Dict[str, str] = {}
        self.comments: List[str] = []
        self.password_inputs = 0
        self._form: Optional[Dict] = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a)
        elif tag == "link" and a.get("href"):
            self.links.append(a)
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a)
        elif tag == "img" and a.get("src"):
            self.imgs.append(a)
        elif tag == "meta" and a.get("name"):
            self.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            t = a.get("type", "text").lower()
            if t == "password":
                self.password_inputs += 1
            if self._form is not None:
                self._form["inputs"].append(t)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None

    def handle_comment(self, data):
        self.comments.append(data)


# --------------------------------------------------------------------------- #
# Knowledge base: exposed files
# --------------------------------------------------------------------------- #
@dataclass
class PathCheck:
    path: str
    title: str
    severity: str
    category: str
    pattern: "re.Pattern"
    html_ok: bool = False      # the file legitimately returns text/html


CATEGORIES: Dict[str, Tuple[str, str]] = {
    "vcs": ("Version-control metadata lets an attacker download source code, history and frequently embedded credentials.",
            "Keep VCS directories out of the web root (deploy build artifacts, not a checkout) and deny dot-files, "
            "e.g. nginx: location ~ /\\.(?!well-known) { deny all; }  /  Apache: RedirectMatch 404 /\\.(?!well-known)."),
    "secrets": ("Credential or key material is directly downloadable.",
                "Remove the file from the web root now, rotate every credential/key it contains, and keep secrets in "
                "environment variables or a secrets manager outside the document root."),
    "backup": ("Backups and database dumps expose application source and data.",
               "Delete backup/dump files from the web root, store backups off-server, and rotate any credentials "
               "contained in the exposed data."),
    "config": ("Configuration and dependency manifests reveal internals that help an attacker target known vulnerabilities.",
               "Deny direct access to configuration and manifest files or move them outside the document root."),
    "debug": ("Debug and diagnostic endpoints leak configuration, environment, memory or request data.",
              "Disable debug/diagnostic endpoints in production, or restrict them by network ACL and authentication."),
    "admin": ("Administrative tooling is reachable from the public internet.",
              "Restrict admin interfaces to a VPN/IP allow-list and enforce strong authentication (ideally MFA)."),
    "logs": ("Log files can contain tokens, internal paths, IP addresses and user data.",
             "Store logs outside the web root, deny direct access, and rotate any secrets that appear in them."),
    "api": ("API documentation exposes the full attack surface of the backend.",
            "Require authentication for API docs in production, or serve them only on an internal network."),
    "info": ("The resource discloses information useful for reconnaissance (user names, technologies, paths).",
             "Restrict or disable the endpoint if it is not required."),
}

_ENV = r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S*"
_SQL = r"(?:CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|-- MySQL dump|-- PostgreSQL database dump|-- Dumping data)"
_KEY = r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"
_LOG = (r"(?:\[(?:error|warn|notice|debug|info)\]|\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|"
        r"PHP (?:Warning|Notice|Fatal)|\"(?:GET|POST) /\S* HTTP/\d)")
_SQLITE = r"\ASQLite format 3\x00"


def _p(path, title, sev, cat, pattern, html_ok=False) -> PathCheck:
    return PathCheck(path, title, sev, cat, re.compile(pattern, re.I | re.M), html_ok)


def build_path_checks() -> List[PathCheck]:
    L: List[PathCheck] = []
    # --- version control ---------------------------------------------------
    L += [
        _p("/.git/HEAD", "Git repository exposed (.git/HEAD)", "HIGH", "vcs", r"\Aref:\s*refs/"),
        _p("/.git/config", "Git configuration exposed (.git/config)", "HIGH", "vcs", r"^\[core\]"),
        _p("/.svn/entries", "Subversion metadata exposed (.svn/entries)", "HIGH", "vcs", r"\A\d{1,2}\r?\n"),
        _p("/.svn/wc.db", "Subversion working-copy database exposed", "HIGH", "vcs", _SQLITE),
        _p("/.hg/hgrc", "Mercurial configuration exposed (.hg/hgrc)", "HIGH", "vcs", r"^\[(?:paths|ui)\]"),
        _p("/.DS_Store", "macOS .DS_Store file exposed (lists file names)", "LOW", "config", r"\A\x00\x00\x00\x01Bud1"),
    ]
    # --- secrets -----------------------------------------------------------
    for suffix in ("", ".local", ".production", ".prod", ".development", ".staging", ".backup", ".bak", ".old"):
        L.append(_p("/.env" + suffix, "Environment file exposed (.env%s)" % suffix, "CRITICAL", "secrets", _ENV))
    L += [
        _p("/.git-credentials", "Git credentials file exposed", "CRITICAL", "secrets", r"://[^/\s:@]+:[^@\s]+@"),
        _p("/.npmrc", "npm configuration exposed (.npmrc)", "HIGH", "secrets", r"_authToken|^registry\s*=|_password"),
        _p("/.pypirc", "PyPI credentials exposed (.pypirc)", "HIGH", "secrets", r"^\[(?:distutils|pypi)\]"),
        _p("/.aws/credentials", "AWS credentials file exposed", "CRITICAL", "secrets", r"aws_access_key_id|aws_secret_access_key"),
        _p("/.docker/config.json", "Docker registry credentials exposed", "HIGH", "secrets", r"\"auths\"\s*:"),
        _p("/.ssh/id_rsa", "SSH private key exposed", "CRITICAL", "secrets", _KEY),
        _p("/id_rsa", "SSH private key exposed", "CRITICAL", "secrets", _KEY),
        _p("/server.key", "TLS private key exposed (server.key)", "CRITICAL", "secrets", _KEY),
        _p("/private.key", "Private key exposed (private.key)", "CRITICAL", "secrets", _KEY),
        _p("/privkey.pem", "Private key exposed (privkey.pem)", "CRITICAL", "secrets", _KEY),
        _p("/key.pem", "Private key exposed (key.pem)", "CRITICAL", "secrets", _KEY),
        _p("/.htpasswd", "Apache password file exposed (.htpasswd)", "HIGH", "secrets",
           r"^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$|[A-Za-z0-9./]{13}\s*$)"),
        _p("/.bash_history", "Shell history exposed (.bash_history)", "HIGH", "secrets", r"^(?:cd|ls|sudo|ssh|git|mysql|cat|vi|nano|wget|curl) "),
        _p("/sftp-config.json", "SFTP deployment credentials exposed", "CRITICAL", "secrets", r"\"(?:host|user|password)\"\s*:"),
        _p("/.vscode/sftp.json", "VS Code SFTP credentials exposed", "CRITICAL", "secrets", r"\"(?:host|username|password)\"\s*:"),
        _p("/config/secrets.yml", "Rails secrets.yml exposed", "CRITICAL", "secrets", r"secret_key_base"),
        _p("/config/database.yml", "Database configuration exposed (database.yml)", "HIGH", "secrets", r"adapter:|password:|database:"),
        _p("/database.yml", "Database configuration exposed (database.yml)", "HIGH", "secrets", r"adapter:|password:|database:"),
        _p("/appsettings.json", "ASP.NET appsettings.json exposed", "HIGH", "secrets", r"ConnectionStrings|\"Logging\"|\"AllowedHosts\""),
        _p("/appsettings.Development.json", "ASP.NET appsettings.Development.json exposed", "HIGH", "secrets", r"ConnectionStrings|\"Logging\""),
        _p("/web.config", "IIS web.config is downloadable", "HIGH", "secrets", r"<configuration"),
        _p("/web.config.bak", "IIS web.config backup exposed", "HIGH", "secrets", r"<configuration"),
        _p("/local_settings.py", "Django local_settings.py exposed", "HIGH", "secrets", r"SECRET_KEY|DATABASES\s*="),
        _p("/app/etc/env.php", "Magento env.php exposed", "CRITICAL", "secrets", r"'db'\s*=>|'crypt'\s*=>"),
    ]
    for name in ("wp-config.php.bak", "wp-config.php~", "wp-config.php.old", "wp-config.php.save", "wp-config.txt"):
        L.append(_p("/" + name, "WordPress config backup exposed (%s)" % name, "CRITICAL", "secrets", r"DB_PASSWORD|DB_NAME|AUTH_KEY"))
    for name in ("config.php.bak", "config.php.old", "config.php~", "config.inc.php.bak", "settings.php.bak"):
        L.append(_p("/" + name, "Application config backup exposed (%s)" % name, "HIGH", "secrets", r"<\?php|passw|db_|database"))
    # --- backups / database files -----------------------------------------
    zip_, gz_, tar_ = r"\APK\x03\x04", r"\A\x1f\x8b", r"(?s)\A.{257}ustar"
    for name in ("backup.zip", "site.zip", "www.zip", "web.zip", "website.zip", "public_html.zip", "html.zip",
                 "archive.zip", "old.zip", "db.zip", "wwwroot.zip"):
        L.append(_p("/" + name, "Site archive exposed (%s)" % name, "HIGH", "backup", zip_))
    for name in ("backup.tar.gz", "backup.tgz", "site.tar.gz", "www.tar.gz", "dump.sql.gz", "backup.sql.gz", "database.sql.gz"):
        L.append(_p("/" + name, "Compressed backup exposed (%s)" % name, "HIGH", "backup", gz_))
    L.append(_p("/backup.tar", "Tar backup exposed (backup.tar)", "HIGH", "backup", tar_))
    for name in ("backup.sql", "db.sql", "database.sql", "dump.sql", "data.sql", "db_backup.sql", "mysql.sql"):
        L.append(_p("/" + name, "Database dump exposed (%s)" % name, "CRITICAL", "backup", _SQL))
    for name in ("database.sqlite", "db.sqlite", "db.sqlite3", "app.db", "data.db"):
        L.append(_p("/" + name, "SQLite database exposed (%s)" % name, "CRITICAL", "backup", _SQLITE))
    # --- configuration / manifests ----------------------------------------
    L += [
        _p("/.htaccess", ".htaccess is downloadable", "MEDIUM", "config", r"RewriteEngine|AuthType|<IfModule|^\s*(?:Options|Require|Deny from|Allow from)\b"),
        _p("/php.ini", "php.ini exposed", "MEDIUM", "config", r"^\s*(?:display_errors|memory_limit|extension|upload_max_filesize)\s*="),
        _p("/.user.ini", ".user.ini exposed", "MEDIUM", "config", r"^\s*(?:display_errors|auto_prepend_file|memory_limit)\s*="),
        _p("/WEB-INF/web.xml", "Java WEB-INF/web.xml exposed", "HIGH", "config", r"<web-app"),
        _p("/composer.json", "composer.json exposed", "LOW", "config", r"\"require\"\s*:"),
        _p("/composer.lock", "composer.lock exposed", "LOW", "config", r"\"packages\"\s*:"),
        _p("/package.json", "package.json exposed", "LOW", "config", r"\"(?:dependencies|devDependencies|scripts)\"\s*:"),
        _p("/package-lock.json", "package-lock.json exposed", "LOW", "config", r"\"lockfileVersion\""),
        _p("/yarn.lock", "yarn.lock exposed", "LOW", "config", r"^# yarn lockfile"),
        _p("/Gemfile", "Gemfile exposed", "LOW", "config", r"^\s*(?:source|gem)\s+['\"]"),
        _p("/Gemfile.lock", "Gemfile.lock exposed", "LOW", "config", r"^GEM\b|^DEPENDENCIES\b"),
        _p("/requirements.txt", "requirements.txt exposed", "LOW", "config", r"^[A-Za-z0-9_.-]+\s*(?:==|>=|<=|~=)\s*\d"),
        _p("/docker-compose.yml", "docker-compose.yml exposed", "MEDIUM", "config", r"^services:|^version:"),
        _p("/docker-compose.yaml", "docker-compose.yaml exposed", "MEDIUM", "config", r"^services:|^version:"),
        _p("/Dockerfile", "Dockerfile exposed", "MEDIUM", "config", r"^FROM\s+\S+"),
        _p("/.gitlab-ci.yml", "GitLab CI configuration exposed", "LOW", "config", r"^(?:stages|script|image|variables):"),
        _p("/.travis.yml", "Travis CI configuration exposed", "LOW", "config", r"^(?:language|script|install|before_install):"),
        _p("/Jenkinsfile", "Jenkinsfile exposed", "LOW", "config", r"\bpipeline\s*\{|\bnode\s*\{"),
        _p("/.idea/workspace.xml", "JetBrains IDE workspace exposed", "MEDIUM", "config", r"<project\b"),
        _p("/crossdomain.xml", "Wildcard Flash cross-domain policy (crossdomain.xml)", "MEDIUM", "config",
           r"allow-access-from\s+domain\s*=\s*[\"']\*[\"']"),
        _p("/clientaccesspolicy.xml", "Wildcard Silverlight access policy", "MEDIUM", "config", r"domain\s+uri\s*=\s*[\"']\*[\"']"),
    ]
    # --- logs --------------------------------------------------------------
    for path in ("/error_log", "/error.log", "/access.log", "/debug.log", "/php_errors.log", "/application.log",
                 "/logs/error.log", "/logs/access.log", "/log/error.log", "/storage/logs/laravel.log",
                 "/npm-debug.log", "/yarn-error.log"):
        L.append(_p(path, "Log file exposed (%s)" % path, "HIGH", "logs", _LOG))
    # --- debug / diagnostics ----------------------------------------------
    for path in ("/phpinfo.php", "/info.php", "/php_info.php", "/pi.php", "/test.php"):
        L.append(_p(path, "phpinfo() page exposed (%s)" % path, "MEDIUM", "debug", r"phpinfo\(\)|PHP Version\s*</?\w*>?\s*\d|<title>phpinfo", True))
    L += [
        _p("/server-status", "Apache mod_status exposed (/server-status)", "MEDIUM", "debug", r"Apache Server Status|Server Version:", True),
        _p("/server-info", "Apache mod_info exposed (/server-info)", "MEDIUM", "debug", r"Apache Server Information|Server Module", True),
        _p("/nginx_status", "nginx stub_status exposed", "LOW", "debug", r"Active connections:\s*\d+"),
        _p("/stub_status", "nginx stub_status exposed", "LOW", "debug", r"Active connections:\s*\d+"),
        _p("/elmah.axd", "ELMAH error log exposed", "HIGH", "debug", r"Error Log for|ELMAH", True),
        _p("/trace.axd", "ASP.NET trace viewer exposed", "HIGH", "debug", r"Application Trace", True),
        _p("/_profiler/", "Symfony profiler exposed", "HIGH", "debug", r"Symfony Profiler|sf-toolbar", True),
        _p("/telescope", "Laravel Telescope exposed", "HIGH", "debug", r"Laravel Telescope", True),
        _p("/_ignition/health-check", "Laravel Ignition debug endpoint exposed", "HIGH", "debug", r"can_execute_commands"),
        _p("/console", "Werkzeug / Flask debug console exposed", "CRITICAL", "debug", r"Werkzeug|Interactive Console", True),
        _p("/actuator", "Spring Boot Actuator index exposed", "MEDIUM", "debug", r"\"_links\"\s*:"),
        _p("/actuator/env", "Spring Boot Actuator /env exposed", "HIGH", "debug", r"\"propertySources\"|\"activeProfiles\""),
        _p("/env", "Spring Boot /env exposed", "HIGH", "debug", r"\"propertySources\"|\"activeProfiles\""),
        _p("/actuator/heapdump", "Spring Boot heap dump downloadable", "CRITICAL", "debug", r"\AJAVA PROFILE"),
        _p("/heapdump", "Java heap dump downloadable", "CRITICAL", "debug", r"\AJAVA PROFILE"),
        _p("/actuator/httptrace", "Spring Boot httptrace exposed", "HIGH", "debug", r"\"traces\"\s*:"),
        _p("/actuator/configprops", "Spring Boot configprops exposed", "HIGH", "debug", r"\"contexts\"|\"beans\""),
        _p("/actuator/mappings", "Spring Boot mappings exposed", "MEDIUM", "debug", r"\"dispatcherServlets\"|\"contexts\""),
        _p("/metrics", "Prometheus metrics exposed (/metrics)", "MEDIUM", "debug", r"^# (?:HELP|TYPE) "),
        _p("/actuator/prometheus", "Prometheus metrics exposed (actuator)", "MEDIUM", "debug", r"^# (?:HELP|TYPE) "),
        _p("/debug/pprof/", "Go pprof profiler exposed", "HIGH", "debug", r"Types of profiles available|/debug/pprof/", True),
        _p("/debug/vars", "Go expvar endpoint exposed", "MEDIUM", "debug", r"\"cmdline\"|\"memstats\""),
        _p("/_cat/indices", "Elasticsearch _cat API exposed", "HIGH", "debug", r"health\s+status\s+index"),
        _p("/_cluster/health", "Elasticsearch cluster API exposed", "HIGH", "debug", r"\"cluster_name\""),
    ]
    # --- admin tooling -----------------------------------------------------
    for path in ("/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/myadmin/"):
        L.append(_p(path, "phpMyAdmin exposed (%s)" % path, "MEDIUM", "admin", r"phpMyAdmin|pma_", True))
    for path in ("/adminer.php", "/adminer/"):
        L.append(_p(path, "Adminer database tool exposed (%s)" % path, "MEDIUM", "admin", r"Adminer", True))
    # --- API docs / enumeration -------------------------------------------
    for path in ("/swagger.json", "/swagger/v1/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api/swagger.json"):
        L.append(_p(path, "API specification exposed (%s)" % path, "LOW", "api", r"\"(?:swagger|openapi)\"\s*:"))
    for path in ("/swagger-ui.html", "/swagger-ui/", "/docs", "/redoc"):
        L.append(_p(path, "Interactive API docs exposed (%s)" % path, "LOW", "api", r"swagger-ui|Swagger UI|redoc", True))
    L += [
        _p("/graphiql", "GraphiQL IDE exposed", "MEDIUM", "api", r"GraphiQL", True),
        _p("/wp-json/wp/v2/users", "WordPress REST API user enumeration", "LOW", "info", r"\"slug\"\s*:"),
        _p("/xmlrpc.php", "WordPress XML-RPC endpoint enabled", "LOW", "info", r"XML-RPC server accepts POST requests only"),
    ]
    return L


PATH_CHECKS = build_path_checks()

# --------------------------------------------------------------------------- #
# Knowledge base: directory listing, errors, secrets
# --------------------------------------------------------------------------- #
COMMON_DIRS = [
    "/", "/images/", "/img/", "/uploads/", "/upload/", "/files/", "/assets/", "/static/", "/media/",
    "/backup/", "/backups/", "/logs/", "/log/", "/tmp/", "/temp/", "/data/", "/db/", "/includes/", "/inc/",
    "/config/", "/admin/", "/private/", "/old/", "/test/", "/dev/", "/scripts/", "/js/", "/css/",
    "/public/", "/storage/", "/vendor/", "/node_modules/", "/.git/", "/wp-content/", "/wp-content/uploads/",
    "/wp-includes/", "/icons/",
]

DIR_LISTING_RE = [re.compile(p, re.I) for p in (
    r"<title>\s*Index of\s*/", r"<h1>\s*Index of\s*/", r"Directory listing for\s*/",
    r"<title>\s*Directory Listing For", r"\[To Parent Directory\]", r"<h1>\s*Directory Listing -- /",
    r"<title>\s*Directory:\s*/", r"<a href=\"\?C=[NMSD];O=[AD]\"", r"\bParent Directory\s*</a>",
)]
SENSITIVE_NAMES = re.compile(
    r"(?i)\.(sql|bak|old|zip|tar|gz|7z|rar|env|pem|key|log|conf|cfg|ini|sqlite|db|csv|xlsx?)$|"
    r"(?:^|/)\.(git|svn|env|htpasswd)|passw|secret|backup|dump|credential")

ERROR_PATTERNS = [
    # (label, severity, regex, explanation)
    ("Django debug mode (DEBUG=True)", "HIGH", r"You're seeing this error because you have\s*<code>DEBUG = True",
     "Django DEBUG=True leaks settings, source paths and environment details."),
    ("Werkzeug / Flask debugger", "HIGH", r"Werkzeug Debugger|The debugger caught an exception",
     "The interactive Werkzeug debugger can allow remote code execution."),
    ("Laravel / Symfony debug page", "HIGH", r"Whoops!\s*There was an error|Illuminate\\\\|Symfony\\\\Component",
     "Framework debug pages disclose source code, environment and stack traces."),
    ("Python traceback", "MEDIUM", r"Traceback \(most recent call last\)", "A Python stack trace is returned to clients."),
    ("Java stack trace", "MEDIUM", r"(?m)^\s+at [\w$.]+\([\w$]+\.java:\d+\)|java\.lang\.\w+(?:Exception|Error)|org\.springframework\.|javax\.servlet",
     "A Java stack trace is returned to clients."),
    ("PHP error message", "MEDIUM",
     r"(?:<b>)?(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\s.{0,300}?\bon line\s*(?:<b>)?\d+",
     "PHP error messages reveal file paths and code behaviour (display_errors is on)."),
    ("ASP.NET error page", "MEDIUM", r"Server Error in '.{0,80}' Application|\[HttpException\]|System\.Web\.",
     "ASP.NET detailed errors are enabled (customErrors off)."),
    ("SQL error message", "MEDIUM",
     r"You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|Microsoft OLE DB Provider|"
     r"PostgreSQL.{0,40}ERROR|mysqli?_\w+\(\)|SQLite3?::",
     "Database error text is returned to clients - often a sign of injectable queries."),
    ("Node.js stack trace", "MEDIUM", r"(?m)^\s+at .+ \(.+\.(?:js|ts):\d+:\d+\)", "A Node.js stack trace is returned to clients."),
    ("Ruby on Rails exception", "MEDIUM", r"ActionController::\w+|ActiveRecord::\w+|app/controllers/",
     "Rails exception details are returned to clients."),
    ("Server version banner in error page", "LOW",
     r"(?:Apache|nginx|Microsoft-IIS|lighttpd|LiteSpeed|Tomcat|Jetty)[/ ]\d+(?:\.\d+)+",
     "Error pages display the web server product and version."),
]
ERROR_PATTERNS = [(a, b, re.compile(c, re.I), d) for a, b, c, d in ERROR_PATTERNS]

SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Private key block", re.compile(_KEY)),
]
SENSITIVE_COMMENT = re.compile(
    r"(?i)\b(passw(?:or)?d|passwd|secret|api[_ -]?key|apikey|token|credentials?|private key|username)\b|"
    r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
VERSION_RE = re.compile(r"\d+\.\d+")

DISCLOSURE_HEADERS = {
    # header: (severity, title)
    "x-powered-by": ("LOW", "X-Powered-By header discloses the technology stack"),
    "x-aspnet-version": ("LOW", "X-AspNet-Version header discloses the ASP.NET version"),
    "x-aspnetmvc-version": ("LOW", "X-AspNetMvc-Version header discloses the MVC version"),
    "x-generator": ("LOW", "X-Generator header discloses the CMS / generator"),
    "x-application-context": ("LOW", "X-Application-Context header discloses the Spring application name"),
    "x-debug-token": ("MEDIUM", "Symfony debug token header present (profiler enabled)"),
    "x-debug-token-link": ("MEDIUM", "Symfony debug token link header present (profiler enabled)"),
    "x-backend-server": ("LOW", "X-Backend-Server header discloses internal hostnames"),
    "x-server": ("LOW", "X-Server header discloses backend information"),
    "x-version": ("LOW", "X-Version header discloses application version"),
    "x-sourcefiles": ("LOW", "X-SourceFiles header discloses source file paths"),
    "x-runtime": ("INFO", "X-Runtime header discloses processing time (Rails)"),
    "x-drupal-cache": ("INFO", "Drupal cache header reveals the CMS"),
    "x-mod-pagespeed": ("INFO", "X-Mod-Pagespeed header discloses module version"),
}
TECH_COOKIES = {"phpsessid": "PHP", "jsessionid": "Java servlet container", "asp.net_sessionid": "ASP.NET",
                "cfid": "ColdFusion", "cftoken": "ColdFusion", "laravel_session": "Laravel",
                "ci_session": "CodeIgniter", "connect.sid": "Node.js / Express"}


# --------------------------------------------------------------------------- #
# Soft-404 fingerprinting (avoid false positives on catch-all sites)
# --------------------------------------------------------------------------- #
class Soft404:
    def __init__(self):
        self.samples: List[Tuple[int, int, str]] = []

    def learn(self, r: Response):
        if r.ok:
            self.samples.append((r.status, len(r.body), hashlib.md5(r.body).hexdigest()))

    @property
    def catch_all(self) -> bool:
        return any(s[0] == 200 for s in self.samples)

    def matches(self, r: Response) -> bool:
        for status, length, digest in self.samples:
            if r.status != status:
                continue
            if hashlib.md5(r.body).hexdigest() == digest:
                return True
            if length and abs(len(r.body) - length) <= max(64, int(length * 0.03)):
                return True
        return False


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class Scanner:
    def __init__(self, target: str, client: HTTPClient, enabled: List[str], threads: int = 10,
                 max_dirs: int = 15, verbose: bool = False, quiet: bool = False):
        self.raw_target = target.strip()
        self.client = client
        self.enabled = enabled
        self.threads = max(1, threads)
        self.max_dirs = max_dirs
        self.verbose = verbose
        self.quiet = quiet
        self.findings: List[Finding] = []
        self.passed: List[str] = []
        self.errors: List[str] = []
        self.home: Optional[Response] = None
        self.hops: List[Response] = []
        self.base = ""
        self._seen = set()
        self._lock = threading.Lock()
        self._page = None
        self._soft404: Optional[Soft404] = None

    # ----------------------------- plumbing ------------------------------ #
    def log(self, msg: str):
        if not self.quiet:
            print(msg, file=sys.stderr, flush=True)

    def vlog(self, msg: str):
        if self.verbose:
            self.log(C.p("DIM", "      " + msg))

    def add(self, check_id, title, severity, category, description, remediation, url=None, evidence=""):
        f = Finding(check_id, title, severity, category, description, remediation, url or self.base, evidence)
        key = (check_id, f.url, title)
        with self._lock:
            if key in self._seen:
                return
            self._seen.add(key)
            self.findings.append(f)

    def ok(self, msg: str):
        with self._lock:
            if msg not in self.passed:
                self.passed.append(msg)

    def fetch_follow(self, url: str, max_redirects: int = 5) -> Tuple[Response, List[Response]]:
        hops: List[Response] = []
        r = self.client.request(url)
        while r.status in (301, 302, 303, 307, 308) and len(hops) < max_redirects:
            loc = r.header("Location")
            if not loc:
                break
            hops.append(r)
            r = self.client.request(urllib.parse.urljoin(r.url, loc))
        return r, hops

    def page(self) -> Optional[PageParser]:
        if self._page is None:
            self._page = False
            if self.home and self.home.ok:
                ctype = (self.home.header("Content-Type") or "").lower()
                text = self.home.text
                if "html" in ctype or text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                    p = PageParser()
                    try:
                        p.feed(text)
                        p.close()
                    except Exception:
                        pass
                    self._page = p
        return self._page or None

    def soft404(self) -> Soft404:
        if self._soft404 is None:
            s = Soft404()
            for suffix in (".html", "/", ".php", ".txt"):
                s.learn(self.client.request("%s/%s%s" % (self.base, rnd(14), suffix), max_body=16384))
            self._soft404 = s
            if s.catch_all:
                self.vlog("target answers 200 for unknown paths (soft-404); using content fingerprints")
        return self._soft404

    # ------------------------------- run --------------------------------- #
    def run(self) -> ScanResult:
        t0 = time.monotonic()
        res = ScanResult(target=self.raw_target, started=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
        if not self._prepare():
            res.errors = self.errors
            res.findings = self.findings
            res.duration = time.monotonic() - t0
            res.requests = self.client.request_count
            res.score, res.grade = compute_score(self.findings)
            return res
        res.final_url = self.home.url
        for key, label in MODULES:
            if key not in self.enabled:
                continue
            self.log("  [*] %s" % label)
            try:
                getattr(self, "mod_" + key)()
            except KeyboardInterrupt:
                raise
            except Exception as e:  # a failing module must not abort the scan
                self.errors.append("%s: %r" % (key, e))
                self.vlog("module %s failed: %r" % (key, e))
        res.findings = sorted(self.findings, key=lambda f: (-SEV_RANK[f.severity], f.category, f.title))
        res.passed = self.passed
        res.errors = self.errors
        res.duration = time.monotonic() - t0
        res.requests = self.client.request_count
        res.score, res.grade = compute_score(self.findings)
        return res

    def _prepare(self) -> bool:
        raw = self.raw_target
        explicit = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw))
        candidates = [raw] if explicit else ["https://" + raw, "http://" + raw]
        last: Optional[Response] = None
        for cand in candidates:
            if urllib.parse.urlsplit(cand).scheme not in ("http", "https"):
                self.errors.append("Unsupported URL scheme: %s" % cand)
                return False
            r, hops = self.fetch_follow(cand)
            last = r
            if r.ok:
                self.home, self.hops = r, hops
                break
            if "CERTIFICATE_VERIFY_FAILED" in r.error.upper() or "certificate verify failed" in r.error.lower():
                self.add("TLS-CERT", "TLS certificate failed validation", "HIGH", "Transport / TLS",
                         "Clients cannot verify the server certificate (expired, self-signed, wrong host or untrusted CA).",
                         "Install a valid certificate from a trusted CA that matches the hostname and renew it before expiry.",
                         url=cand, evidence=r.error[:200])
                self.errors.append("Certificate verification failed - re-run with -k/--insecure to continue the scan.")
                return False
        if not self.home:
            self.errors.append("Could not connect to %s (%s)" % (raw, last.error if last else "unknown error"))
            return False
        final = urllib.parse.urlsplit(self.home.url)
        self.base = "%s://%s" % (final.scheme, final.netloc)
        for h in self.hops:
            self.vlog("redirect %s -> %s" % (h.status, h.header("Location")))
        self.log("  target %s -> HTTP %s (%d bytes)" % (self.home.url, self.home.status, len(self.home.body)))
        return True

    # ----------------------------- modules ------------------------------- #
    def mod_transport(self):
        cat = "Transport / TLS"
        p = urllib.parse.urlsplit(self.base)
        # https -> http downgrades in the redirect chain
        for h in self.hops:
            nxt = urllib.parse.urljoin(h.url, h.header("Location") or "")
            if urllib.parse.urlsplit(h.url).scheme == "https" and urllib.parse.urlsplit(nxt).scheme == "http":
                self.add("TRANSPORT-DOWNGRADE", "HTTPS redirects to plain HTTP", "HIGH", cat,
                         "An HTTPS URL redirects to HTTP, exposing traffic and cookies.",
                         "Redirect to HTTPS only; never downgrade.", url=h.url, evidence="%s -> %s" % (h.url, nxt))
        if p.scheme == "https":
            if p.port not in (None, 443):
                return
            r = self.client.request("http://%s/" % p.hostname)
            if not r.ok:
                self.ok("Plain HTTP (port 80) is not reachable")
                return
            loc = r.header("Location") or ""
            if r.status in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
                self.ok("HTTP redirects to HTTPS (%d)" % r.status)
            else:
                self.add("TRANSPORT-NOREDIRECT", "HTTP is served without redirecting to HTTPS", "MEDIUM", cat,
                         "Port 80 answers with content instead of redirecting to HTTPS, so users can browse insecurely "
                         "and are exposed to downgrade / sniffing attacks.",
                         "Redirect all HTTP requests to HTTPS (301) and enable HSTS.",
                         url="http://%s/" % p.hostname, evidence="HTTP %d, Location: %s" % (r.status, loc or "-"))
        else:
            r = self.client.request("https://%s/" % p.hostname)
            if r.ok or "certificate" in r.error.lower():
                self.add("TRANSPORT-NOREDIRECT", "Site is reachable over HTTP and does not enforce HTTPS", "MEDIUM", cat,
                         "HTTPS is available but the HTTP site is still served in clear text.",
                         "Redirect HTTP to HTTPS and enable HSTS.", evidence="HTTPS port 443 answers as well")
            else:
                self.add("TRANSPORT-NOHTTPS", "Site is not served over HTTPS", "MEDIUM", cat,
                         "All traffic, including credentials and session cookies, is sent in clear text.",
                         "Deploy a TLS certificate (e.g. Let's Encrypt) and redirect all traffic to HTTPS.",
                         evidence="Only plain HTTP is available")

    def mod_tls(self):
        cat = "Transport / TLS"
        p = urllib.parse.urlsplit(self.base)
        if p.scheme != "https":
            return
        host, port = p.hostname, p.port or 443
        timeout = self.client.timeout
        cert = None
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    cert, version = ss.getpeercert(), ss.version()
        except ssl.SSLCertVerificationError as e:
            self.add("TLS-CERT", "TLS certificate failed validation", "HIGH", cat,
                     "Clients cannot verify the server certificate (expired, self-signed, wrong host or untrusted CA).",
                     "Install a valid certificate from a trusted CA that matches the hostname and renew it before expiry.",
                     evidence=str(getattr(e, "verify_message", e))[:200])
            version = None
        except (ssl.SSLError, OSError) as e:
            self.vlog("TLS handshake failed: %s" % e)
            return
        if cert and cert.get("notAfter"):
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            if days < 14:
                self.add("TLS-EXPIRY", "TLS certificate expires in %d days" % days, "MEDIUM", cat,
                         "An expired certificate causes browser warnings and outages.",
                         "Renew now and automate renewal (ACME / certbot).", evidence="notAfter: %s" % cert["notAfter"])
            elif days < 30:
                self.add("TLS-EXPIRY", "TLS certificate expires in %d days" % days, "LOW", cat,
                         "The certificate is close to expiry.", "Renew soon and automate renewal.",
                         evidence="notAfter: %s" % cert["notAfter"])
            else:
                self.ok("TLS certificate valid for %d more days" % days)
        if version:
            if version in ("SSLv3", "TLSv1", "TLSv1.1"):
                self.add("TLS-VERSION", "Negotiated protocol is %s" % version, "HIGH", cat,
                         "Deprecated protocol versions have known weaknesses.", "Allow TLS 1.2 and 1.3 only.", evidence=version)
            else:
                self.ok("Negotiated %s" % version)
        for label, ver in (("TLS 1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLS 1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
            if ver is None:
                continue
            res = self._probe_tls(host, port, ver)
            if res is True:
                self.add("TLS-LEGACY-" + label.replace(" ", ""), "Deprecated %s is supported" % label, "MEDIUM", cat,
                         "%s was deprecated by RFC 8996 and is vulnerable to protocol-level attacks (BEAST, POODLE-TLS)." % label,
                         "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.", evidence="Handshake succeeded using %s" % label)
            elif res is None:
                self.vlog("%s support could not be tested from this client" % label)

    def _probe_tls(self, host, port, version) -> Optional[bool]:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        except (ValueError, ssl.SSLError):
            return None
        try:
            with socket.create_connection((host, port), timeout=self.client.timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    return True
        except (ssl.SSLError, OSError):
            return False

    # ---- headers ---- #
    @staticmethod
    def _parse_csp(values: List[str]) -> Dict[str, List[str]]:
        d: Dict[str, List[str]] = {}
        for v in values:
            for part in v.split(";"):
                toks = part.strip().split()
                if toks:
                    d.setdefault(toks[0].lower(), [t for t in toks[1:]])
        return d

    def mod_headers(self):
        cat = "Security Headers"
        r = self.home
        url = r.url
        https = urllib.parse.urlsplit(url).scheme == "https"
        h = r.header
        csp_values = r.header_all("Content-Security-Policy")
        csp = self._parse_csp(csp_values)

        if https:
            hsts = h("Strict-Transport-Security")
            if not hsts:
                self.add("HDR-HSTS", "Missing Strict-Transport-Security (HSTS) header", "MEDIUM", cat,
                         "Without HSTS browsers may connect over HTTP first, enabling SSL-stripping attacks.",
                         "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", url=url,
                         evidence="Header absent")
            else:
                m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
                age = int(m.group(1)) if m else 0
                if age == 0:
                    self.add("HDR-HSTS", "HSTS is disabled (max-age missing or 0)", "MEDIUM", cat,
                             "The HSTS header does not enforce HTTPS.", "Use max-age of at least 31536000 (one year).",
                             url=url, evidence=hsts)
                elif age < 15552000:
                    self.add("HDR-HSTS-SHORT", "HSTS max-age is too short (%d s)" % age, "LOW", cat,
                             "A short HSTS lifetime leaves users unprotected between visits.",
                             "Use max-age of at least 31536000 (one year).", url=url, evidence=hsts)
                else:
                    self.ok("HSTS enabled (max-age=%d)" % age)
                if "includesubdomains" not in hsts.lower():
                    self.add("HDR-HSTS-SUBS", "HSTS does not include subdomains", "INFO", cat,
                             "Subdomains can still be reached over HTTP and may be used to set cookies for the parent domain.",
                             "Add includeSubDomains once all subdomains support HTTPS.", url=url, evidence=hsts)

        # Content-Security-Policy
        if not csp_values:
            ro = h("Content-Security-Policy-Report-Only")
            if ro:
                self.add("HDR-CSP", "CSP is in report-only mode (not enforced)", "LOW", cat,
                         "Report-only policies do not block anything.", "Promote the policy to Content-Security-Policy.",
                         url=url, evidence=ro[:200])
            else:
                self.add("HDR-CSP", "Missing Content-Security-Policy header", "MEDIUM", cat,
                         "CSP is the strongest browser-side mitigation against XSS and data injection.",
                         "Add a restrictive policy, e.g. default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
                         url=url, evidence="Header absent")
        else:
            script_src = csp.get("script-src", csp.get("default-src"))
            weak = []
            if script_src is None:
                weak.append("no script-src/default-src: scripts are unrestricted")
            else:
                low = [t.lower() for t in script_src]
                protected = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in low) or "'strict-dynamic'" in low
                if "'unsafe-inline'" in low and not protected:
                    weak.append("'unsafe-inline' allowed for scripts")
                if "'unsafe-eval'" in low:
                    weak.append("'unsafe-eval' allowed")
                bad = [t for t in script_src if t in ("*", "http:", "https:", "data:")]
                if bad:
                    weak.append("overly broad script source(s): %s" % " ".join(bad))
            if weak:
                self.add("HDR-CSP-WEAK", "Content-Security-Policy is weak", "MEDIUM", cat,
                         "The policy can be bypassed: " + "; ".join(weak) + ".",
                         "Remove unsafe-inline/unsafe-eval (use nonces or hashes) and avoid wildcard sources.",
                         url=url, evidence="; ".join(csp_values)[:240])
            else:
                self.ok("Content-Security-Policy is present and restricts scripts")
            missing = [d for d in ("object-src", "base-uri", "frame-ancestors")
                       if d not in csp and not (d == "object-src" and "default-src" in csp)]
            if missing:
                self.add("HDR-CSP-DIRECTIVES", "CSP is missing recommended directives", "LOW", cat,
                         "Missing: %s. Fallback to permissive defaults is possible." % ", ".join(missing),
                         "Add object-src 'none'; base-uri 'self'; frame-ancestors 'self' (or 'none').",
                         url=url, evidence="; ".join(csp_values)[:240])

        # Clickjacking
        xfo = h("X-Frame-Options")
        if not xfo and "frame-ancestors" not in csp:
            self.add("HDR-XFO", "Clickjacking protection missing (X-Frame-Options / frame-ancestors)", "MEDIUM", cat,
                     "The page can be embedded in a hostile frame and used for UI-redress attacks.",
                     "Add X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors.", url=url, evidence="Neither header present")
        elif xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            self.add("HDR-XFO-VALUE", "X-Frame-Options has an unsupported value", "LOW", cat,
                     "Only DENY and SAMEORIGIN are reliably honoured (ALLOW-FROM is obsolete).",
                     "Use DENY or SAMEORIGIN, or CSP frame-ancestors.", url=url, evidence=xfo)
        else:
            self.ok("Clickjacking protection present")

        xcto = h("X-Content-Type-Options")
        if not xcto or xcto.strip().lower() != "nosniff":
            self.add("HDR-XCTO", "Missing X-Content-Type-Options: nosniff", "LOW", cat,
                     "Browsers may MIME-sniff responses and execute uploaded content as script.",
                     "Add X-Content-Type-Options: nosniff", url=url, evidence=xcto or "Header absent")
        else:
            self.ok("X-Content-Type-Options: nosniff")

        rp = h("Referrer-Policy")
        if not rp:
            self.add("HDR-REFERRER", "Missing Referrer-Policy header", "LOW", cat,
                     "Full URLs (possibly containing tokens) may leak to third parties via the Referer header.",
                     "Add Referrer-Policy: strict-origin-when-cross-origin (or stricter).", url=url, evidence="Header absent")
        elif rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
            self.add("HDR-REFERRER-WEAK", "Referrer-Policy leaks full URLs", "LOW", cat,
                     "The configured policy sends the full URL to other origins.",
                     "Use strict-origin-when-cross-origin, same-origin or no-referrer.", url=url, evidence=rp)
        else:
            self.ok("Referrer-Policy: %s" % rp)

        if not h("Permissions-Policy") and not h("Feature-Policy"):
            self.add("HDR-PERMISSIONS", "Missing Permissions-Policy header", "INFO", cat,
                     "Powerful browser features (camera, microphone, geolocation) are not explicitly restricted.",
                     "Add Permissions-Policy: camera=(), microphone=(), geolocation=()", url=url, evidence="Header absent")
        if not (h("Cross-Origin-Opener-Policy") or h("Cross-Origin-Resource-Policy") or h("Cross-Origin-Embedder-Policy")):
            self.add("HDR-COOP", "Cross-origin isolation headers not set (COOP/CORP/COEP)", "INFO", cat,
                     "Without these headers the page is not isolated from cross-origin windows and cannot mitigate Spectre-style leaks.",
                     "Consider Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-site.",
                     url=url, evidence="Headers absent")
        xxp = h("X-XSS-Protection")
        if xxp and xxp.strip().startswith("1") and "mode=block" not in xxp.lower():
            self.add("HDR-XXSS", "X-XSS-Protection enables the legacy XSS auditor", "LOW", cat,
                     "The legacy auditor can introduce vulnerabilities in old browsers and is removed from modern ones.",
                     "Set X-XSS-Protection: 0 (or remove it) and rely on CSP.", url=url, evidence=xxp)
        if h("Public-Key-Pins"):
            self.add("HDR-HPKP", "Deprecated Public-Key-Pins header in use", "LOW", cat,
                     "HPKP is deprecated and can permanently lock users out if misconfigured.",
                     "Remove the header; use Certificate Transparency monitoring instead.", url=url, evidence=h("Public-Key-Pins")[:120])
        if r.header_all("Set-Cookie"):
            cc = (h("Cache-Control") or "").lower()
            if not re.search(r"no-store|private|no-cache", cc):
                self.add("HDR-CACHE", "Response setting cookies is cacheable", "LOW", cat,
                         "Shared caches may store personalised responses or Set-Cookie headers.",
                         "Add Cache-Control: no-store (or private) to dynamic pages that set cookies.",
                         url=url, evidence="Cache-Control: %s" % (h("Cache-Control") or "absent"))

    # ---- cookies ---- #
    @staticmethod
    def _parse_cookie(raw: str) -> Tuple[str, Dict[str, str]]:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].partition("=")[0].strip()
        attrs: Dict[str, str] = {}
        for p in parts[1:]:
            k, _, v = p.partition("=")
            attrs[k.strip().lower()] = v.strip()
        return name, attrs

    def mod_cookies(self):
        cat = "Cookies"
        https = urllib.parse.urlsplit(self.base).scheme == "https"
        issues: Dict[str, List[str]] = {"secure": [], "httponly": [], "samesite": [], "none-insecure": []}
        sev: Dict[str, str] = {}
        techs = set()
        seen = set()
        for resp in list(self.hops) + [self.home]:
            for raw in resp.header_all("Set-Cookie"):
                name, attrs = self._parse_cookie(raw)
                if not name or name in seen:
                    continue
                seen.add(name)
                sessionish = bool(re.search(r"(?i)sess|sid|auth|token|jwt|login|user", name))
                csrf = bool(re.search(r"(?i)csrf|xsrf", name))
                if https and "secure" not in attrs:
                    issues["secure"].append(name)
                    sev["secure"] = "MEDIUM" if sessionish else sev.get("secure", "LOW")
                if "httponly" not in attrs and not csrf:
                    issues["httponly"].append(name)
                    sev["httponly"] = "MEDIUM" if sessionish else sev.get("httponly", "LOW")
                ss = attrs.get("samesite", "").lower()
                if not ss:
                    issues["samesite"].append(name)
                elif ss == "none" and "secure" not in attrs:
                    issues["none-insecure"].append(name)
                if name.lower() in TECH_COOKIES:
                    techs.add("%s (%s)" % (name, TECH_COOKIES[name.lower()]))
        if not seen:
            return
        defs = {
            "secure": ("COOKIE-SECURE", "Cookies set without the Secure flag", "Cookies can be sent over unencrypted HTTP and intercepted.",
                       "Add the Secure attribute to every cookie."),
            "httponly": ("COOKIE-HTTPONLY", "Cookies set without the HttpOnly flag", "JavaScript (and therefore XSS) can read these cookies.",
                         "Add the HttpOnly attribute to session and authentication cookies."),
            "samesite": ("COOKIE-SAMESITE", "Cookies set without a SameSite attribute", "Browsers apply defaults inconsistently, leaving CSRF exposure.",
                         "Set SameSite=Lax (or Strict) explicitly."),
            "none-insecure": ("COOKIE-SAMESITE-NONE", "SameSite=None cookies without Secure", "Browsers reject or downgrade these cookies.",
                              "SameSite=None requires the Secure attribute."),
        }
        for key, names in issues.items():
            if names:
                cid, title, desc, fix = defs[key]
                self.add(cid, title, sev.get(key, "MEDIUM" if key == "none-insecure" else "LOW"), cat, desc, fix,
                         evidence="Cookies: " + ", ".join(sorted(names)))
        if not any(issues.values()):
            self.ok("All %d cookies have Secure/HttpOnly/SameSite as expected" % len(seen))
        if techs:
            self.add("COOKIE-TECH", "Cookie names reveal the server technology", "INFO", cat,
                     "Default session cookie names disclose the platform.", "Rename the session cookie to a neutral name.",
                     evidence=", ".join(sorted(techs)))

    # ---- information disclosure ---- #
    def mod_disclosure(self):
        cat = "Information Disclosure"
        r = self.home
        url = r.url
        server = r.header("Server")
        if server:
            if VERSION_RE.search(server):
                self.add("INFO-SERVER-VERSION", "Server header discloses software version", "LOW", cat,
                         "Exact versions let attackers look up matching vulnerabilities.",
                         "Hide versions (Apache: ServerTokens Prod; nginx: server_tokens off; IIS: remove via URL Rewrite).",
                         url=url, evidence="Server: " + server)
            else:
                self.add("INFO-SERVER-NAME", "Server header discloses software name", "INFO", cat,
                         "The web server product is advertised.", "Suppress or genericise the Server header.",
                         url=url, evidence="Server: " + server)
            if re.search(r"(?i)\((ubuntu|debian|centos|red hat|fedora|win32|win64|unix|amazon|suse)", server):
                self.add("INFO-SERVER-OS", "Server header discloses the operating system", "LOW", cat,
                         "The operating system distribution is revealed.", "Use ServerTokens Prod (Apache) or equivalent.",
                         url=url, evidence="Server: " + server)
        for name, (sev, title) in DISCLOSURE_HEADERS.items():
            val = r.header(name)
            if val:
                shown = "-".join(w.capitalize() for w in name.split("-"))
                self.add("INFO-HDR-" + name.upper(), title, sev, cat,
                         "The header exposes implementation details that aid reconnaissance.",
                         "Remove the %s header at the application or reverse-proxy layer." % shown,
                         url=url, evidence="%s: %s" % (shown, val[:120]))
        for resp in list(self.hops) + [r]:
            for k, v in resp.headers:
                if k.lower() in ("set-cookie", "date"):
                    continue
                m = PRIVATE_IP.search(v)
                if m:
                    self.add("INFO-INTERNAL-IP", "Internal IP address leaked in response headers", "LOW", cat,
                             "Private addressing reveals network topology.", "Strip or rewrite internal addresses at the edge.",
                             url=resp.url, evidence="%s: %s" % (k, v[:120]))
        page = self.page()
        if page:
            gen = page.meta.get("generator")
            if gen:
                self.add("INFO-GENERATOR", "Meta generator tag discloses CMS / version", "LOW" if VERSION_RE.search(gen) else "INFO", cat,
                         "The generator tag advertises the CMS and version.", "Remove the generator meta tag.",
                         url=url, evidence=gen[:120])
        if not server and not any(r.header(h) for h in DISCLOSURE_HEADERS):
            self.ok("No server/technology headers disclosed")

    # ---- CORS ---- #
    def mod_cors(self):
        cat = "CORS"
        host = urllib.parse.urlsplit(self.base).hostname
        tests = [("an arbitrary origin", "https://evil.example"), ("the null origin", "null"),
                 ("a look-alike origin", "https://%s.evil.example" % host)]
        wildcard_noted = False
        for label, origin in tests:
            r = self.client.request(self.base + "/", headers={"Origin": origin})
            if not r.ok:
                continue
            acao = r.header("Access-Control-Allow-Origin")
            creds = (r.header("Access-Control-Allow-Credentials") or "").lower() == "true"
            if not acao:
                continue
            ev = "Origin: %s -> ACAO: %s, ACAC: %s" % (origin, acao, creds)
            if acao == "*":
                if creds:
                    self.add("CORS-WILDCARD-CREDS", "CORS wildcard combined with credentials", "HIGH", cat,
                             "Allow-Origin * together with Allow-Credentials true signals a broken policy.",
                             "Use an explicit allow-list of origins.", evidence=ev)
                elif not wildcard_noted:
                    wildcard_noted = True
                    self.add("CORS-WILDCARD", "CORS allows any origin (*)", "INFO", cat,
                             "Any website can read responses from this host. Fine for public data, wrong for private data.",
                             "Restrict to an allow-list unless the content is intentionally public.", evidence=ev)
            elif acao == origin:
                self.add("CORS-REFLECT-" + origin[:12], "CORS reflects %s" % label, "HIGH" if creds else "LOW", cat,
                         "The server echoes untrusted origins in Access-Control-Allow-Origin%s."
                         % (" and allows credentials, so any site can read authenticated responses" if creds else ""),
                         "Validate Origin against a strict allow-list (exact match) and never reflect it blindly.", evidence=ev)

    # ---- HTTP methods ---- #
    def mod_methods(self):
        cat = "HTTP Methods"
        r = self.client.request(self.base + "/", method="OPTIONS")
        allow = (r.header("Allow") or r.header("Public") or "") if r.ok else ""
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        dav = methods & {"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}
        if dav:
            self.add("METHODS-DAV", "WebDAV methods are enabled", "MEDIUM", cat,
                     "WebDAV can allow file upload/modification and information disclosure.",
                     "Disable WebDAV unless required, and enforce authentication.", evidence="Allow: " + allow)
        if methods & {"PUT", "DELETE"}:
            self.add("METHODS-WRITE", "State-changing methods advertised on the site root (PUT/DELETE)", "LOW", cat,
                     "Verify these methods require authentication and are intended for this resource.",
                     "Restrict the Allow list to the methods the application actually needs.", evidence="Allow: " + allow)
        if "CONNECT" in methods:
            self.add("METHODS-CONNECT", "CONNECT method advertised", "MEDIUM", cat,
                     "An open CONNECT method can turn the server into a proxy.", "Disable CONNECT.", evidence="Allow: " + allow)
        token = rnd(16)
        t = self.client.request(self.base + "/", method="TRACE", headers={"X-WebSecScan-Trace": token})
        if t.status == 200 and token in t.text:
            self.add("METHODS-TRACE", "HTTP TRACE is enabled", "MEDIUM", cat,
                     "TRACE echoes requests back and enables cross-site tracing attacks that can expose HttpOnly cookies / auth headers.",
                     "Disable TRACE (Apache: TraceEnable off; nginx and IIS: block the method).", evidence="TRACE echoed the request")
        elif t.ok:
            self.ok("TRACE is disabled")

    # ---- HTML ---- #
    def mod_html(self):
        cat = "HTML Content"
        page = self.page()
        if not page:
            return
        r = self.home
        url = r.url
        sp = urllib.parse.urlsplit(url)
        host = sp.hostname

        if sp.scheme == "http" and page.password_inputs:
            self.add("HTML-PWD-HTTP", "Password field served over plain HTTP", "HIGH", cat,
                     "Credentials are transmitted in clear text and can be intercepted or injected into.",
                     "Serve the page and its form target over HTTPS only.", url=url,
                     evidence="%d password input(s) on an HTTP page" % page.password_inputs)
        if sp.scheme == "https":
            bad = [f["action"] for f in page.forms if f["action"].lower().startswith("http://")]
            if bad:
                self.add("HTML-FORM-HTTP", "HTTPS page posts a form to an HTTP URL", "HIGH", cat,
                         "Form data is sent unencrypted.", "Use HTTPS (or relative) form actions.", url=url, evidence=", ".join(bad[:5]))
            active = [s["src"] for s in page.scripts if s["src"].lower().startswith("http://")]
            active += [f["src"] for f in page.iframes if f["src"].lower().startswith("http://")]
            active += [l["href"] for l in page.links if "stylesheet" in l.get("rel", "").lower() and l["href"].lower().startswith("http://")]
            passive = [i["src"] for i in page.imgs if i["src"].lower().startswith("http://")]
            if active:
                self.add("HTML-MIXED-ACTIVE", "Active mixed content (scripts/frames/styles loaded over HTTP)", "MEDIUM", cat,
                         "Resources loaded over HTTP can be modified by a network attacker and compromise the whole page.",
                         "Load every sub-resource over HTTPS and add upgrade-insecure-requests to the CSP.",
                         url=url, evidence=", ".join(active[:5]))
            if passive:
                self.add("HTML-MIXED-PASSIVE", "Passive mixed content (images loaded over HTTP)", "LOW", cat,
                         "Insecure images leak browsing activity and can be swapped.", "Load images over HTTPS.",
                         url=url, evidence=", ".join(passive[:5]))
        no_sri = []
        for tag, key, items in (("script", "src", page.scripts),
                                 ("stylesheet", "href", [l for l in page.links if "stylesheet" in l.get("rel", "").lower()])):
            for it in items:
                u = urllib.parse.urljoin(url, it[key])
                pu = urllib.parse.urlsplit(u)
                if pu.scheme in ("http", "https") and pu.hostname and pu.hostname != host and not it.get("integrity"):
                    no_sri.append(u)
        if no_sri:
            self.add("HTML-SRI", "Third-party resources loaded without Subresource Integrity", "LOW", cat,
                     "If the third-party host is compromised, malicious code runs on your pages.",
                     "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to external scripts/styles, or self-host them.",
                     url=url, evidence=", ".join(no_sri[:5]) + (" (+%d more)" % (len(no_sri) - 5) if len(no_sri) > 5 else ""))
        hits = []
        for c in page.comments:
            if c.strip().lower().startswith(("[if", "<![endif")):
                continue
            if SENSITIVE_COMMENT.search(c):
                hits.append(redact(c, 90))
        if hits:
            self.add("HTML-COMMENTS", "HTML comments contain potentially sensitive information", "LOW", cat,
                     "Comments are visible to every visitor and often contain credentials, hostnames or TODOs about weaknesses.",
                     "Strip comments from production builds.", url=url, evidence=" | ".join(hits[:3]))
        found = [name for name, rx in SECRET_PATTERNS if rx.search(r.text)]
        if found:
            self.add("HTML-SECRETS", "Hard-coded secret(s) embedded in the page source", "HIGH", cat,
                     "API keys or private keys in client-side code are public and must be treated as compromised.",
                     "Remove the secret from client code, rotate it, and proxy privileged calls via the backend.",
                     url=url, evidence="Patterns matched: " + ", ".join(found) + " (values not shown)")
        if page.forms:
            self.ok("%d form(s) inspected for insecure actions" % len(page.forms))

    # ---- verbose errors ---- #
    def mod_errors(self):
        cat = "Error Handling"
        probes = [("a non-existent URL", "%s/%s-websecscan" % (self.base, rnd(10))),
                  ("a malformed query string", "%s/?id=%%27%%22&%s[]=1" % (self.base, rnd(5)))]
        reported = set()
        for label, url in probes:
            r = self.client.request(url)
            if not r.ok:
                continue
            text = r.body[:131072].decode("utf-8", "replace")
            for name, sev, rx, expl in ERROR_PATTERNS:
                m = rx.search(text)
                if m and name not in reported:
                    reported.add(name)
                    self.add("ERR-" + re.sub(r"\W+", "-", name)[:30], name, sev, cat, expl + " Triggered by requesting %s." % label,
                             "Disable debug / detailed errors in production and return generic error pages (log details server-side).",
                             url=url, evidence="HTTP %d - matched: %s" % (r.status, redact(m.group(0), 100)))
        if not reported:
            self.ok("Error pages do not expose stack traces, banners or debug information")

    # ---- exposed files ---- #
    def mod_files(self):
        s404 = self.soft404()
        self._check_robots_and_security_txt(s404)
        self.log("      probing %d paths with %d threads" % (len(PATH_CHECKS), self.threads))
        with cf.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futs = [ex.submit(self._probe_path, pc, s404) for pc in PATH_CHECKS]
            for f in cf.as_completed(futs):
                f.result()
        if not any(f.check_id.startswith("FILE-") for f in self.findings):
            self.ok("None of the %d sensitive paths checked were exposed" % len(PATH_CHECKS))

    def _probe_path(self, pc: PathCheck, s404: Soft404):
        url = self.base + pc.path
        r = self.client.request(url, max_body=16384)
        if r.status not in (200, 206) or not r.body:
            return
        if s404.matches(r):
            return
        ctype = (r.header("Content-Type") or "").lower()
        if "text/html" in ctype and not pc.html_ok:
            return
        body = r.body[:16384].decode("latin-1")
        m = pc.pattern.search(body)
        if not m:
            return
        desc, fix = CATEGORIES[pc.category]
        evidence = "HTTP %d, %d bytes, %s" % (r.status, len(r.body), ctype.split(";")[0] or "no content-type")
        if pc.category not in ("secrets", "backup") and "\x00" not in body[:256]:
            ls = body.rfind("\n", 0, m.start()) + 1
            le = body.find("\n", m.end())
            snip = redact(body[ls:(le if le != -1 else len(body))], 90)
            if snip:
                evidence += ' - "%s"' % snip
        else:
            evidence += " - content signature matched (value withheld)"
        self.add("FILE-" + pc.path, pc.title, pc.severity, "Exposed Files",
                 "%s is reachable by anyone at %s. %s" % (pc.title, pc.path, desc), fix, url=url, evidence=evidence)
        self.vlog("FOUND %s" % url)

    def _check_robots_and_security_txt(self, s404: Soft404):
        cat = "Information Disclosure"
        r = self.client.request(self.base + "/robots.txt", max_body=65536)
        if r.status == 200 and not s404.matches(r) and re.search(r"(?i)user-agent\s*:", r.text):
            rx = re.compile(r"(?i)^\s*disallow\s*:\s*(\S*(?:admin|backup|config|private|secret|internal|staging|test|tmp|temp|\.git|sql|dump|passwd|upload|phpmyadmin|logs?)\S*)", re.M)
            paths = rx.findall(r.text)
            if paths:
                self.add("INFO-ROBOTS", "robots.txt advertises sensitive paths", "LOW", cat,
                         "robots.txt is public; listing sensitive directories points attackers straight at them.",
                         "Protect sensitive paths with authentication/ACLs instead of relying on robots.txt.",
                         url=self.base + "/robots.txt", evidence="Disallow: " + ", ".join(paths[:8]))
        found = False
        for p in ("/.well-known/security.txt", "/security.txt"):
            r = self.client.request(self.base + p, max_body=8192)
            if r.status == 200 and not s404.matches(r) and re.search(r"(?i)^\s*contact\s*:", r.text, re.M):
                found = True
                self.ok("security.txt present (%s)" % p)
                break
        if not found:
            self.add("INFO-SECURITYTXT", "No security.txt vulnerability disclosure contact", "INFO", cat,
                     "Researchers have no standard way to report vulnerabilities (RFC 9116).",
                     "Publish /.well-known/security.txt with a Contact: and Expires: field.", evidence="Not found")

    # ---- directory listing ---- #
    def _discover_dirs(self) -> List[str]:
        page = self.page()
        if not page:
            return []
        home = urllib.parse.urlsplit(self.home.url)
        urls = [s["src"] for s in page.scripts] + [l["href"] for l in page.links] + [i["src"] for i in page.imgs]
        out: List[str] = []
        for u in urls:
            if not u or u.startswith(("#", "mailto:", "javascript:", "data:")):
                continue
            pu = urllib.parse.urlsplit(urllib.parse.urljoin(self.home.url, u))
            if pu.netloc != home.netloc:
                continue
            parts = [x for x in posixpath.dirname(pu.path).split("/") if x]
            for i in range(1, len(parts) + 1):
                d = "/" + "/".join(parts[:i]) + "/"
                if d not in COMMON_DIRS and d not in out:
                    out.append(d)
        return out[: self.max_dirs]

    def mod_dirlist(self):
        cat = "Directory Listing"
        dirs = COMMON_DIRS + self._discover_dirs()
        self.log("      checking %d directories" % len(dirs))

        def probe(d: str):
            r = self.client.request(self.base + d, max_body=65536)
            if r.status != 200:
                return
            text = r.body.decode("utf-8", "replace")
            if not any(rx.search(text) for rx in DIR_LISTING_RE):
                return
            names = [n for n in re.findall(r"href=[\"']([^\"'?#]+)[\"']", text)
                     if n not in ("../", "/", "./") and not n.startswith(("..", "http", "?"))]
            sensitive = [n for n in names if SENSITIVE_NAMES.search(n) or SENSITIVE_NAMES.search(d)]
            sev = "HIGH" if sensitive else "MEDIUM"
            self.add("DIRLIST-" + d, "Directory listing enabled on %s" % d, sev, cat,
                     "Anyone can browse the directory contents%s." % (", including files that look sensitive" if sensitive else ""),
                     "Disable auto-indexing (Apache: Options -Indexes; nginx: autoindex off; IIS: disable Directory Browsing) "
                     "and place an index file or deny access.",
                     url=self.base + d,
                     evidence="%d entries visible, e.g. %s" % (len(names), ", ".join(names[:5]) or "n/a"))

        with cf.ThreadPoolExecutor(max_workers=self.threads) as ex:
            for f in [ex.submit(probe, d) for d in dirs]:
                f.result()
        if not any(f.check_id.startswith("DIRLIST-") for f in self.findings):
            self.ok("No directory listing found in %d directories checked" % len(dirs))


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def compute_score(findings: List[Finding]) -> Tuple[int, str]:
    score = max(0, 100 - sum(SEV_PENALTY[f.severity] for f in findings))
    sevs = {f.severity for f in findings}
    if "CRITICAL" in sevs:
        score = min(score, 40)
    elif "HIGH" in sevs:
        score = min(score, 69)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"
    return score, grade


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def counts(findings: List[Finding]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f.severity] += 1
    return c


def print_result(res: ScanResult, min_sev: str):
    print()
    print(C.p("BOLD", "=" * 78))
    print(C.p("BOLD", " %s" % (res.final_url or res.target)))
    c = counts(res.findings)
    gcol = {"A": "OK", "B": "OK", "C": "MEDIUM", "D": "HIGH", "F": "CRITICAL"}[res.grade]
    print(" Grade %s   Score %d/100   %d requests   %.1fs" % (C.p(gcol, " " + res.grade + " "), res.score, res.requests, res.duration))
    print(" " + "  ".join("%s %d" % (C.p(s, s), c[s]) for s in reversed(SEVERITIES)))
    print(C.p("BOLD", "=" * 78))
    shown = [f for f in res.findings if SEV_RANK[f.severity] >= SEV_RANK[min_sev]]
    for f in shown:
        print("\n %s %s" % (C.p(f.severity, " %-8s" % f.severity), C.p("BOLD", f.title)))
        print("   %s" % C.p("DIM", "%s | %s" % (f.category, f.url)))
        if f.evidence:
            print("   Evidence: %s" % f.evidence)
        print("   Fix:      %s" % f.remediation)
    if not shown:
        print("\n " + C.p("OK", "No findings at or above %s." % min_sev))
    if res.passed:
        print("\n" + C.p("OK", " Passed checks (%d)" % len(res.passed)))
        for p in res.passed:
            print("   + %s" % p)
    for e in res.errors:
        print("\n " + C.p("MEDIUM", "Note: ") + e)
    print()


HTML_CSS = """
:root{--bg:#f2f5f7;--panel:#ffffff;--ink:#14212b;--muted:#566674;--line:#d5dde3;--accent:#0c5f73;
--crit:#a3102f;--high:#c8431b;--med:#b78103;--low:#2f7d9b;--info:#8795a1;--ok:#2b7a4b;
--serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
:root:not([data-theme=light]){color-scheme:light dark}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0e1519;--panel:#152028;--ink:#e3eaef;--muted:#93a4b1;--line:#27363f;
--accent:#59b6cb;--crit:#ff5d7d;--high:#ff8a5c;--med:#e5b73b;--low:#5db6d6;--info:#7e8e9a;--ok:#5fc388}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 var(--sans)}
main{max-width:920px;margin:0 auto;padding:40px 20px 80px}
h1{font:600 2rem/1.15 var(--serif);margin:0 0 4px}
h2{font:600 1.35rem/1.25 var(--serif);margin:0;word-break:break-all}
.sub{color:var(--muted);margin:0 0 36px}
section.target{background:var(--panel);border:1px solid var(--line);border-radius:6px;margin:0 0 32px;overflow:hidden}
.head{padding:24px 24px 20px;display:flex;gap:24px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line)}
.grade{font:700 3.4rem/1 var(--serif);width:84px;height:84px;display:grid;place-items:center;border:3px solid currentColor;border-radius:50%;flex:none}
.g-A,.g-B{color:var(--ok)}.g-C{color:var(--med)}.g-D{color:var(--high)}.g-F{color:var(--crit)}
.meta{flex:1;min-width:240px}.meta p{margin:4px 0 0;color:var(--muted);font-size:.9rem}
.bar{display:flex;height:14px;border-radius:3px;overflow:hidden;background:var(--line);margin:0 24px}
.bar i{display:block;height:100%}
.chips{display:flex;gap:8px;flex-wrap:wrap;padding:16px 24px 8px}
.chips button{font:inherit;font-size:.85rem;padding:5px 11px;border:1px solid var(--line);background:transparent;color:var(--ink);border-radius:999px;cursor:pointer}
.chips button[aria-pressed=true]{background:var(--ink);color:var(--panel);border-color:var(--ink)}
.chips button:focus-visible,summary:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.findings{padding:8px 24px 8px}
article{border-top:1px solid var(--line);padding:18px 0 18px 16px;border-left:4px solid var(--info);margin:12px 0}
article.s-CRITICAL{border-left-color:var(--crit)}article.s-HIGH{border-left-color:var(--high)}
article.s-MEDIUM{border-left-color:var(--med)}article.s-LOW{border-left-color:var(--low)}
article[hidden]{display:none}
article h3{margin:0 0 4px;font:600 1.05rem/1.3 var(--sans)}
.sev{font-weight:700;margin-right:8px}.sev-CRITICAL{color:var(--crit)}.sev-HIGH{color:var(--high)}.sev-MEDIUM{color:var(--med)}.sev-LOW{color:var(--low)}.sev-INFO{color:var(--muted)}
article p{margin:6px 0}.where{color:var(--muted);font-size:.85rem;word-break:break-all}
dl{margin:10px 0 0;display:grid;grid-template-columns:90px 1fr;gap:6px 14px;font-size:.92rem}
dt{color:var(--muted)}dd{margin:0}
code{font:.85rem var(--mono);background:var(--bg);padding:2px 6px;border-radius:3px;word-break:break-all}
details{padding:12px 24px 20px;border-top:1px solid var(--line)}summary{cursor:pointer;font-weight:600}
details ul{margin:10px 0 0;padding-left:20px;color:var(--muted)}
.note{margin:0 24px 18px;padding:10px 14px;border-left:4px solid var(--med);background:var(--bg)}
.empty{padding:20px 0;color:var(--muted)}
@media (max-width:560px){dl{grid-template-columns:1fr}dt{margin-top:6px}.head{padding:18px}.findings,.chips{padding-left:18px;padding-right:18px}.bar{margin:0 18px}}
"""

HTML_JS = """
document.querySelectorAll('section.target').forEach(function(sec){
  var btns=sec.querySelectorAll('.chips button');
  btns.forEach(function(b){b.addEventListener('click',function(){
    btns.forEach(function(x){x.setAttribute('aria-pressed',x===b?'true':'false')});
    var s=b.getAttribute('data-sev');
    sec.querySelectorAll('article').forEach(function(a){a.hidden=!(s==='ALL'||a.getAttribute('data-sev')===s)});
  })});
});
"""


def render_html(results: List[ScanResult], generated: str) -> str:
    esc = htmllib.escape
    colors = {"CRITICAL": "var(--crit)", "HIGH": "var(--high)", "MEDIUM": "var(--med)", "LOW": "var(--low)", "INFO": "var(--info)"}
    parts = []
    for res in results:
        c = counts(res.findings)
        total = max(1, sum(c.values()))
        bar = "".join('<i style="width:%.2f%%;background:%s" title="%d %s"></i>' % (100.0 * c[s] / total, colors[s], c[s], s.lower())
                      for s in reversed(SEVERITIES) if c[s])
        chips = ['<button type="button" data-sev="ALL" aria-pressed="true">All (%d)</button>' % sum(c.values())]
        for s in reversed(SEVERITIES):
            if c[s]:
                chips.append('<button type="button" data-sev="%s" aria-pressed="false"><span class="dot" style="background:%s"></span>%s %d</button>'
                             % (s, colors[s], s.capitalize(), c[s]))
        arts = []
        for f in res.findings:
            arts.append(
                '<article class="s-%s" data-sev="%s"><h3><span class="sev sev-%s">%s</span>%s</h3>'
                '<div class="where">%s &middot; %s</div><p>%s</p><dl>%s<dt>Fix</dt><dd>%s</dd></dl></article>'
                % (f.severity, f.severity, f.severity, f.severity.capitalize(), esc(f.title), esc(f.category), esc(f.url),
                   esc(f.description), ('<dt>Evidence</dt><dd><code>%s</code></dd>' % esc(f.evidence)) if f.evidence else "",
                   esc(f.remediation)))
        notes = "".join('<p class="note">%s</p>' % esc(e) for e in res.errors)
        passed = ""
        if res.passed:
            passed = '<details><summary>Passed checks (%d)</summary><ul>%s</ul></details>' % (
                len(res.passed), "".join("<li>%s</li>" % esc(p) for p in res.passed))
        parts.append(
            '<section class="target"><div class="head"><div class="grade g-%s" aria-label="Grade %s">%s</div>'
            '<div class="meta"><h2>%s</h2><p>Score %d of 100. %d requests in %.1f seconds. Started %s.</p></div></div>'
            '<div class="bar" role="img" aria-label="Findings by severity">%s</div>%s<div class="chips">%s</div>'
            '<div class="findings">%s</div>%s</section>'
            % (res.grade, res.grade, res.grade, esc(res.final_url or res.target), res.score, res.requests, res.duration,
               esc(res.started), bar, notes, "".join(chips), "".join(arts) or '<p class="empty">No misconfigurations found.</p>', passed))
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'">'
        '<title>Security misconfiguration report</title><style>%s</style></head><body><main>'
        '<h1>Security misconfiguration report</h1><p class="sub">Generated %s by WebSecScan %s. Findings are automated '
        'observations; verify each one before acting.</p>%s</main><script>%s</script></body></html>'
        % (HTML_CSS, esc(generated), __version__, "".join(parts), HTML_JS))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv):
    ap = argparse.ArgumentParser(
        prog="websecscan", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Web Security Misconfiguration Scanner - checks security headers, exposed files, directory "
                    "listing, information leakage and insecure configuration.\n"
                    "Only scan systems you own or are authorised to test.",
        epilog="modules: " + ", ".join(MODULE_KEYS))
    ap.add_argument("targets", nargs="*", help="URL or hostname (https:// is tried first, then http://)")
    ap.add_argument("-l", "--list", metavar="FILE", help="file with one target per line")
    ap.add_argument("--only", metavar="MODS", help="comma-separated modules to run")
    ap.add_argument("--skip", metavar="MODS", help="comma-separated modules to skip")
    ap.add_argument("-t", "--timeout", type=float, default=10.0, help="request timeout in seconds (default 10)")
    ap.add_argument("--threads", type=int, default=10, help="parallel requests for path/directory checks (default 10)")
    ap.add_argument("--delay", type=float, default=0.0, help="delay in seconds before every request, per thread")
    ap.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates while scanning")
    ap.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                    help="extra request header, e.g. authentication (repeatable)")
    ap.add_argument("--user-agent", default=DEFAULT_UA)
    ap.add_argument("--max-dirs", type=int, default=15, help="extra directories derived from page assets (default 15)")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="INFO", help="hide findings below this level in the console")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="exit with status 2 if a finding is at/above this level")
    ap.add_argument("--json", metavar="FILE", help="write JSON report")
    ap.add_argument("--html", metavar="FILE", help="write self-contained HTML report")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-y", "--yes", action="store_true", help="confirm you are authorised to scan non-local targets")
    ap.add_argument("--version", action="version", version="WebSecScan " + __version__)
    return ap.parse_args(argv)


def confirm_authorization(targets: List[str], yes: bool) -> bool:
    remote = []
    for t in targets:
        host = urllib.parse.urlsplit(t if "://" in t else "//" + t).hostname
        if not host_is_local(host):
            remote.append(host or t)
    if not remote or yes:
        return True
    msg = "You are about to scan non-local target(s): %s\nOnly continue if you own them or hold written permission." % ", ".join(sorted(set(remote)))
    if not sys.stdin.isatty():
        print(msg + "\nRefusing to run non-interactively without --yes.", file=sys.stderr)
        return False
    print(msg, file=sys.stderr)
    return input("Proceed? [y/N] ").strip().lower() in ("y", "yes")


def main(argv=None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    C.enabled = sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None
    targets = list(args.targets)
    if args.list:
        try:
            with open(args.list, encoding="utf-8") as fh:
                targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except OSError as e:
            print("Cannot read %s: %s" % (args.list, e), file=sys.stderr)
            return 1
    if not targets:
        print("No target given. Try: python websecscan.py https://example.com   (see --help)", file=sys.stderr)
        return 1
    enabled = [m for m in MODULE_KEYS]
    for opt, keep in ((args.only, True), (args.skip, False)):
        if opt:
            sel = [m.strip().lower() for m in opt.split(",") if m.strip()]
            unknown = [m for m in sel if m not in MODULE_KEYS]
            if unknown:
                print("Unknown module(s): %s (valid: %s)" % (", ".join(unknown), ", ".join(MODULE_KEYS)), file=sys.stderr)
                return 1
            enabled = [m for m in enabled if (m in sel) == keep]
    headers = {}
    for h in args.header:
        if ":" not in h:
            print("Invalid header %r (expected 'Name: value')" % h, file=sys.stderr)
            return 1
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    if not confirm_authorization(targets, args.yes):
        return 1

    if not args.quiet:
        print(C.p("BOLD", "WebSecScan %s" % __version__) + " - scanning %d target(s); modules: %s" % (len(targets), ", ".join(enabled)), file=sys.stderr)
    results: List[ScanResult] = []
    try:
        for t in targets:
            if not args.quiet:
                print("\n" + C.p("BOLD", ">> " + t), file=sys.stderr)
            client = HTTPClient(timeout=args.timeout, verify=not args.insecure, user_agent=args.user_agent,
                                delay=args.delay, headers=headers)
            scanner = Scanner(t, client, enabled, threads=args.threads, max_dirs=args.max_dirs,
                              verbose=args.verbose, quiet=args.quiet)
            res = scanner.run()
            results.append(res)
            print_result(res, args.min_severity)
    except KeyboardInterrupt:
        print("\nInterrupted - writing partial results.", file=sys.stderr)

    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"tool": "WebSecScan", "version": __version__, "generated": generated,
                       "results": [asdict(r) for r in results]}, fh, indent=2)
        print("JSON report: %s" % args.json, file=sys.stderr)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(results, generated))
        print("HTML report: %s" % args.html, file=sys.stderr)

    if args.fail_on:
        limit = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f.severity] >= limit for r in results for f in r.findings):
            return 2
    if results and all(not r.final_url for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
