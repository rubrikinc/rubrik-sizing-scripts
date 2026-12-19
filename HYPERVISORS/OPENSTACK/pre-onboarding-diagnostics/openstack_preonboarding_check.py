#!/usr/bin/env python3
"""Rubrik OpenStack pre-onboarding diagnostics.

Checks whether an OpenStack environment is ready to be added to Rubrik Security Cloud (RSC), using the same
service account and settings that will be entered in RSC. The script is read-only: it sends only GET requests,
plus the Keystone token request. It uses the Python standard library only, so nothing needs to be installed.

Run with --help for usage. See README.md for prerequisites and how to read the report.
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import html
import http.client
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

SCRIPT_VERSION = "1.0.0"
BASELINE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline.json")
DOCS_URL = "https://docs.rubrik.com/en-us/saas/openstack/openstack_vm_onboarding_prerequisites.html"
DOCS_PROXY_URL = "https://docs.rubrik.com/en-us/saas/openstack/editing_openstack_proxy_vm_environments.html"

PASS = "Pass"
WARNING = "Warning"
FAIL = "Fail"
NOT_CHECKED = "Not checked"
STATUS_ORDER = {PASS: 0, NOT_CHECKED: 0, WARNING: 1, FAIL: 2}

CAT_IDENTITY = "Identity & Auth"
CAT_COMPUTE = "Compute"
CAT_STORAGE = "Storage"
CAT_NETWORK = "Networking"
CAT_IMAGE = "Image Service"
CAT_TLS = "SSL/TLS"
CAT_ENDPOINTS = "API Endpoints"
CAT_VERSIONS = "Versions & Releases"

INTERFACES = ("public", "internal", "admin")
MAX_BODY_CHARS = 300

# Catalog service types that identify each service when matched by type alone.
EXACT_TYPES = {
    "compute": ("compute",),
    "image": ("image",),
    "network": ("network",),
    "block-storage": ("block-storage", "volumev3", "volumev2", "volume", "block-store"),
}
# Case-insensitive prefixes of the catalog type or service name that also identify each service.
PREFIX_MATCH = {
    "compute": ("compute", "nova"),
    "image": ("image", "glance"),
    "network": ("network", "neutron"),
    "block-storage": ("volume", "cinder", "block_storage"),
}
SERVICE_LABEL = {
    "identity": "Keystone (identity)",
    "compute": "Nova (compute)",
    "image": "Glance (image)",
    "network": "Neutron (network)",
    "block-storage": "Cinder (block storage)",
}


# --------------------------------------------------------------------------------------------------------------
# Findings and report
# --------------------------------------------------------------------------------------------------------------


@dataclass
class Finding:
    category: str
    check: str
    status: str
    summary: str
    found: str = ""
    expected: str = ""
    fix: str = ""
    needed_by: str = ""
    docs: str = ""


class Redactor:
    """Removes secrets (password, tokens) from any text that goes into the report."""

    def __init__(self) -> None:
        self._secrets: List[str] = []

    def add(self, secret: Optional[str]) -> None:
        if secret and len(secret) >= 4 and secret not in self._secrets:
            self._secrets.append(secret)

    def scrub(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "***")
        return text


class Report:
    def __init__(self, redactor: Redactor) -> None:
        self.findings: List[Finding] = []
        self._redactor = redactor

    def add(self, category: str, check: str, status: str, summary: str, **kwargs: str) -> Finding:
        finding = Finding(category=category, check=check, status=status, summary=summary, **kwargs)
        for name, value in asdict(finding).items():
            if name not in ("category", "check", "status"):  # fixed labels; scrubbing them could break the counts
                setattr(finding, name, self._redactor.scrub(str(value)))
        if finding.status in (WARNING, FAIL) and not finding.docs:
            finding.docs = DOCS_PROXY_URL if finding.check == "Proxy networking" else DOCS_URL
        self.findings.append(finding)
        return finding

    def counts(self) -> Dict[str, int]:
        counts = {PASS: 0, WARNING: 0, FAIL: 0, NOT_CHECKED: 0}
        for finding in self.findings:
            counts[finding.status] += 1
        return counts

    def score(self) -> int:
        counts = self.counts()
        scored = counts[PASS] + counts[WARNING] + counts[FAIL]
        if scored == 0:
            return 0
        return round(100 * (counts[PASS] + 0.5 * counts[WARNING]) / scored)

    def verdict(self) -> str:
        return "Not Ready" if self.counts()[FAIL] else "Ready"


# --------------------------------------------------------------------------------------------------------------
# HTTP and TLS
# --------------------------------------------------------------------------------------------------------------


class ReadOnlyViolation(Exception):
    """Raised if code tries to send anything other than a GET or the Keystone token request."""


class TransportError(Exception):
    """A request could not be completed (DNS, TCP, TLS or timeout)."""


@dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    body: bytes

    def json(self) -> dict:
        try:
            data = json.loads(self.body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def header(self, name: str) -> str:
        """Case-insensitive header lookup (proxies and HTTP/2 gateways may lowercase header names)."""
        name = name.lower()
        return next((value for key, value in self.headers.items() if key.lower() == name), "")

    def short_body(self, scrub: Callable[[str], str]) -> str:
        # Scrub before cutting: a secret cut in half would no longer match and part of it would reach the report.
        return scrub(self.body.decode("utf-8", "replace").strip().replace("\n", " "))[:MAX_BODY_CHARS]


def as_dict(value: object) -> dict:
    """JSON fields can be null or of an unexpected type on proxied or misconfigured endpoints."""
    return value if isinstance(value, dict) else {}


def as_list(value: object) -> List[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def check_read_only(method: str, url: str) -> None:
    if method == "GET":
        return
    path = urllib.parse.urlsplit(url).path.rstrip("/")
    if method == "POST" and path.endswith("/auth/tokens"):
        return
    raise ReadOnlyViolation("Refusing to send %s %s: this script is read-only" % (method, url))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib signature
        return None


def _partial_chain(ctx: ssl.SSLContext) -> None:
    # Treat every supplied certificate as a trust anchor, even an intermediate, the way a pinned chain behaves.
    flag = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", None)
    if flag is not None:
        ctx.verify_flags |= flag


def _build_opener(ctx: ssl.SSLContext) -> urllib.request.OpenerDirector:
    # ProxyHandler({}) replaces urllib's default handler, which would read proxy settings from the environment.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ctx))


class Transport:
    """Sends HTTP requests. Only GET, plus POST to Keystone's /auth/tokens, is allowed.

    With a CA file, requests that trust the CA verify the server against it (Keystone, and service endpoints whose
    URL contains the project ID). Other endpoints are trusted as presented, the way Rubrik saves their certificates.
    No proxy settings are read; requests go directly to the endpoints.
    """

    def __init__(self, cafile: Optional[str], timeout: int) -> None:
        self.timeout = timeout
        pinned = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        pinned.check_hostname = False
        pinned.verify_mode = ssl.CERT_NONE
        self._pinned_opener = _build_opener(pinned)
        self._ca_opener = self._pinned_opener
        if cafile:
            ca = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ca.check_hostname = False
            ca.load_verify_locations(cafile=cafile)
            ca.verify_mode = ssl.CERT_REQUIRED
            _partial_chain(ca)
            self._ca_opener = _build_opener(ca)

    def request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                body: Optional[dict] = None, trust_ca: bool = True) -> HttpResponse:
        check_read_only(method, url)
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise TransportError("unsupported URL scheme in %s" % url)
        opener = self._ca_opener if trust_ca else self._pinned_opener
        data = json.dumps(body).encode("utf-8") if body is not None else None
        all_headers = {"Accept": "application/json", "User-Agent": "rubrik-openstack-preonboarding/" + SCRIPT_VERSION}
        if data is not None:
            all_headers["Content-Type"] = "application/json"
        all_headers.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=all_headers)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return HttpResponse(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as err:
            return HttpResponse(err.code, dict(err.headers.items()) if err.headers else {}, err.read() or b"")
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError, http.client.HTTPException,
                ValueError) as err:
            reason = getattr(err, "reason", err)
            raise TransportError(str(reason)) from None


@dataclass
class TlsResult:
    ok: bool
    error: str = ""
    leaf_der: bytes = b""
    chain_der: List[bytes] = field(default_factory=list)


def tls_probe(host: str, port: int, timeout: int, tls12_only: bool = False, cafile: Optional[str] = None,
              cadata: Optional[str] = None) -> TlsResult:
    """Opens a TLS connection. Verifies the chain only when cafile or cadata is given. Hostnames are not checked."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    try:
        if cafile or cadata:
            if cafile:
                ctx.load_verify_locations(cafile=cafile)
            if cadata:
                ctx.load_verify_locations(cadata=cadata)
            ctx.verify_mode = ssl.CERT_REQUIRED
            _partial_chain(ctx)
        else:
            ctx.verify_mode = ssl.CERT_NONE
    except (ssl.SSLError, OSError) as err:
        return TlsResult(ok=False, error="could not load the CA certificate: %s" % err)
    if tls12_only:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                leaf = tls.getpeercert(binary_form=True) or b""
                chain: List[bytes] = []
                get_chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
                if get_chain is not None:
                    for cert in get_chain() or []:
                        chain.append(cert if isinstance(cert, bytes) else cert.public_bytes(ssl.ENCODING_DER))
                return TlsResult(ok=True, leaf_der=leaf, chain_der=chain)
    except ssl.SSLCertVerificationError as err:
        return TlsResult(ok=False, error=err.verify_message or str(err))
    except (ssl.SSLError, OSError) as err:
        return TlsResult(ok=False, error=str(err))


def host_port(url: str) -> Tuple[str, int]:
    parts = urllib.parse.urlsplit(url)
    return parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)


# --------------------------------------------------------------------------------------------------------------
# Keystone and catalog helpers
# --------------------------------------------------------------------------------------------------------------


@dataclass
class TokenResult:
    status: int
    token: str = ""
    data: dict = field(default_factory=dict)
    error: str = ""


class Keystone:
    def __init__(self, transport: Transport, auth_url: str, username: str, password: str, user_domain: str,
                 redactor: Redactor) -> None:
        self.transport = transport
        self.auth_url = auth_url.rstrip("/")
        self.username = username
        self._password = password
        self.user_domain = user_domain
        self._redactor = redactor

    def token(self, scope: Optional[dict], domain_key: str = "name", token_id: Optional[str] = None) -> TokenResult:
        """Requests a token. With token_id, an existing token is rescoped and the password is not sent again."""
        if token_id:
            auth: dict = {"identity": {"methods": ["token"], "token": {"id": token_id}}}
        else:
            auth = {
                "identity": {
                    "methods": ["password"],
                    "password": {"user": {"name": self.username, "domain": {domain_key: self.user_domain},
                                          "password": self._password}},
                }
            }
        if scope is not None:
            auth["scope"] = scope
        elif not token_id:
            # Explicitly unscoped: otherwise Keystone scopes it to the user's default project, and clouds with
            # allow_rescope_scoped_token = false then refuse the system, domain and project rescopes.
            auth["scope"] = "unscoped"
        try:
            resp = self.transport.request("POST", self.auth_url + "/auth/tokens", body={"auth": auth})
        except TransportError as err:
            return TokenResult(status=0, error=str(err))
        if resp.status != 201:
            return TokenResult(status=resp.status, error=resp.short_body(self._redactor.scrub))
        token = resp.header("X-Subject-Token")
        self._redactor.add(token)
        return TokenResult(status=201, token=token, data=as_dict(resp.json().get("token")))

    def get(self, token: str, path_or_url: str) -> HttpResponse:
        url = path_or_url if "://" in path_or_url else self.auth_url + path_or_url
        return self.transport.request("GET", url, headers={"X-Auth-Token": token})


def catalog_services(token_data: dict) -> List[dict]:
    catalog = token_data.get("catalog")
    return catalog if isinstance(catalog, list) else []


def endpoint_region(endpoint: dict) -> str:
    return endpoint.get("region_id") or endpoint.get("region") or ""


def matches_prefix(kind: str, service: dict) -> bool:
    values = ((service.get("type") or "").lower(), (service.get("name") or "").lower())
    return any(v.startswith(p) for v in values for p in PREFIX_MATCH[kind])


def matches_exact(kind: str, service: dict) -> bool:
    return (service.get("type") or "").lower() in EXACT_TYPES[kind]


def pick_endpoint(services: List[dict], kind: str, region: str, interface: str,
                  exact: bool) -> Tuple[Optional[dict], Optional[str]]:
    """Returns (service, url) for the first matching service and endpoint in catalog order."""
    for service in services:
        matched = matches_exact(kind, service) if exact else matches_prefix(kind, service)
        if not matched:
            continue
        for endpoint in service.get("endpoints") or []:
            if endpoint.get("interface") == interface and endpoint_region(endpoint) == region:
                return service, endpoint.get("url")
    return None, None


def identity_endpoint(services: List[dict], region: str, interface: str) -> Optional[str]:
    for service in services:
        if (service.get("type") or "").lower() == "identity":
            for endpoint in service.get("endpoints") or []:
                if endpoint.get("interface") == interface and endpoint_region(endpoint) == region:
                    return endpoint.get("url")
    return None


def version_tuple(value: str) -> Tuple[int, ...]:
    # Only the leading numbers count, so a build suffix such as 9.6.3-p2-29012 reads as 9.6.3.
    match = re.match(r"\d+(?:\.\d+)*", value.strip())
    return tuple(int(part) for part in match.group(0).split(".")) if match else ()


def api_root(url: str) -> Optional[str]:
    """Cuts a service URL after its version segment, e.g. https://h:8776/v3/abc -> https://h:8776/v3/."""
    parts = urllib.parse.urlsplit(url)
    match = re.match(r"^(.*?/v\d+(?:\.\d+)?)(?:/|$)", parts.path)
    if not match:
        return None
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, match.group(1) + "/", "", ""))


def max_microversion(data: dict, version_id: str) -> Optional[str]:
    candidates = []
    if isinstance(data.get("version"), dict):
        candidates.append(data["version"])
    versions = data.get("versions")
    if isinstance(versions, dict):  # some deployments wrap the list as {"values": [...]}
        versions = versions.get("values")
    if isinstance(versions, list):
        candidates.extend(v for v in versions if isinstance(v, dict))
    for candidate in candidates:
        if str(candidate.get("id", "")).startswith(version_id):
            return candidate.get("version") or ""
    return None


def with_suffix(url: str, suffix: str) -> str:
    url = url.rstrip("/")
    return url if url.endswith(suffix) else url + suffix


def cinder_v3(url: str) -> str:
    # Rubrik uses the Cinder v3 API, so a v2 catalog URL is checked as v3.
    return re.sub(r"/v2(?=/|$)", "/v3", url)


# --------------------------------------------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------------------------------------------


@dataclass
class ProjectToken:
    project_id: str
    project_name: str
    token: str
    catalog: List[dict]


class Checker:
    def __init__(self, args: argparse.Namespace, password: str, baseline: dict, transport: Transport,
                 redactor: Redactor, verbose: bool = False) -> None:
        self.verbose = verbose
        self.args = args
        self.baseline = baseline
        self.transport = transport
        self.redactor = redactor
        self.report = Report(redactor)
        self.keystone = Keystone(transport, args.auth_url, args.username, password, args.user_domain, redactor)
        self.timeout = int(baseline["request_timeout_seconds"])
        self.scoped: Optional[TokenResult] = None
        self.scope_kind = ""
        self.projects: List[ProjectToken] = []
        self.service_urls: Dict[str, str] = {}
        self.overrides: Dict[str, str] = dict(args.endpoint_override or [])
        self.tls_targets: List[Tuple[str, str, int]] = []
        self.unscoped_token = ""
        self.pinned_kinds: set = set()  # services whose endpoint certificate Rubrik saves at add time
        self.lookup_failed: set = set()  # services in the catalog that inventory refresh cannot find
        self.identity_url = self.keystone.auth_url  # where Keystone calls go after login; see check_identity_endpoint

    def progress(self, message: str) -> None:
        if self.verbose:
            print("  " + message, flush=True)

    # ---- entry point ----

    def run(self) -> Report:
        self.progress("Checking the Keystone URL and certificate")
        stop_reason = self.check_keystone_url()
        if stop_reason:
            self._skip_rest(stop_reason)
            return self.report
        self.check_keystone_tls()
        self.progress("Logging in")
        if not self.check_login():
            self._skip_rest("Login failed, so the remaining checks were not run.")
            return self.report
        self.check_identity_endpoint()
        self.check_keystone_read_and_region()
        self.check_projects()
        self.check_domains()
        if self.projects:
            self.progress("Checking the service catalog, certificates and API versions")
            self.check_catalog()
            self.check_overrides()
            self.check_service_tls()
            self.check_versions()
            self.check_reads()
            self.progress("Checking the proxy network")
            self.check_proxy_networking()
        else:
            self.report.add(CAT_ENDPOINTS, "Service checks", NOT_CHECKED,
                            "No project accepted a token, so the catalog, certificate, version, read-access and "
                            "proxy checks were not run.")
        self.progress("Checking TLS 1.2 support")
        self._check_protocol(self.tls_targets)
        return self.report

    def _skip_rest(self, why: str) -> None:
        self._check_protocol(self.tls_targets)
        self.report.add(CAT_ENDPOINTS, "Remaining checks", NOT_CHECKED, why)

    # ---- 1. Identity & Auth ----

    def check_keystone_url(self) -> Optional[str]:
        """Returns why the run must stop (unreachable, or not HTTPS so the password must not be sent), or None."""
        url = self.args.auth_url
        parts = urllib.parse.urlsplit(url)
        expected = "The Keystone v3 root over HTTPS, for example https://keystone.example.com:5000/v3"
        problems: List[str] = []
        status = PASS
        if parts.scheme != "https":
            status, problems = FAIL, ["the URL must use https"]
        if not re.search(r"/v3/?$", parts.path):
            status = FAIL
            problems.append("the URL must end with /v3")
        elif parts.path.endswith("/"):
            status = max(status, WARNING, key=STATUS_ORDER.get)
            problems.append("remove the trailing slash; RSC uses the URL exactly as typed")
        try:
            resp = self.transport.request("GET", url)
        except TransportError as err:
            if self.args.cacert and parts.scheme == "https" and tls_probe(*host_port(url), self.timeout).ok:
                # Keystone answers TLS, so the request failed on the CA: report the certificate, not the network.
                if self.check_keystone_tls() == FAIL:
                    return "Keystone's certificate does not validate against the CA you supplied, so the password " \
                           "was not sent and the remaining checks were not run."
            self.report.add(CAT_IDENTITY, "Keystone URL format", FAIL, "Keystone is not reachable from this host.",
                            found="%s (%s)" % (url, err), expected=expected,
                            fix="Check the URL, DNS, port and firewall. Run this script from the network the "
                                "Rubrik cluster is (or will be) in.",
                            needed_by="Add environment")
            return "Keystone could not be reached, so the remaining checks were not run."
        if 300 <= resp.status < 400:
            status = max(status, WARNING, key=STATUS_ORDER.get)
            problems.append("the URL redirects to %s; enter the final URL instead"
                            % (resp.header("Location") or "another URL"))
        elif resp.status == 200:
            version = as_dict(resp.json().get("version"))
            if not str(version.get("id", "")).startswith("v3"):
                status = FAIL
                problems.append("the URL did not return a Keystone v3 version document")
        else:
            status = max(status, WARNING, key=STATUS_ORDER.get)
            problems.append("GET on the URL returned HTTP %d" % resp.status)
        if status == PASS:
            self.report.add(CAT_IDENTITY, "Keystone URL format", PASS, "Keystone v3 root over HTTPS.", found=url,
                            needed_by="Add environment")
        else:
            text = "; ".join(problems)  # not str.capitalize(): it would lowercase the redirect URL
            self.report.add(CAT_IDENTITY, "Keystone URL format", status, "The Keystone URL needs a change.",
                            found=url, expected=expected, fix=text[:1].upper() + text[1:] + ".",
                            needed_by="Add environment")
        if parts.scheme != "https":
            return "The Keystone URL does not use HTTPS, so the password was not sent and the remaining checks " \
                   "were not run."
        return None

    def check_login(self) -> bool:
        # The password is sent once, for an unscoped token; every scoped token is then obtained from that token.
        # Fewer password attempts means a typo cannot lock the account on clouds with a lockout policy.
        needed = "Add environment, Inventory Refresh, Backup, Restore"
        unscoped = self.keystone.token(None)
        if unscoped.status == 0:
            self.report.add(CAT_IDENTITY, "Login", FAIL, "The token request could not be sent.", found=unscoped.error,
                            fix="Check network access to Keystone from this host.", needed_by=needed)
            return False
        if 300 <= unscoped.status < 400:
            # Not a credential problem, and no second password attempt: the URL itself is wrong.
            self.report.add(CAT_IDENTITY, "Login", FAIL, "Keystone redirected the token request.",
                            found="HTTP %d on POST %s/auth/tokens" % (unscoped.status, self.keystone.auth_url),
                            expected="HTTP 201 from the Keystone URL as entered",
                            fix="Enter the final Keystone URL (see Keystone URL format) in RSC and rerun this script "
                                "with it.", needed_by=needed)
            return False
        if unscoped.status == 401:
            self._diagnose_bad_credentials(unscoped, needed)
            return False
        if unscoped.status != 201:
            # Not a credential problem (for example 404 from a wrong URL, or 5xx), so no second password attempt.
            self.report.add(CAT_IDENTITY, "Login", FAIL, "Keystone did not issue a token.",
                            found="HTTP %d on POST %s/auth/tokens: %s" % (unscoped.status, self.keystone.auth_url,
                                                                         unscoped.error),
                            expected="HTTP 201 (or 401 for wrong credentials)",
                            fix="Check the Keystone URL (see Keystone URL format) and that Keystone is healthy, then "
                                "rerun this script.", needed_by=needed)
            return False
        self.unscoped_token = unscoped.token
        system = self.keystone.token({"system": {"all": True}}, token_id=self.unscoped_token)
        if system.status == 201:
            self.scoped, self.scope_kind = system, "system"
        else:
            domain = self.keystone.token({"domain": {"name": self.args.user_domain}}, token_id=self.unscoped_token)
            if domain.status == 201:
                self.scoped, self.scope_kind = domain, "domain"
        if self.scoped is not None:
            roles = ", ".join(sorted(str(r.get("name", "")) for r in as_list(self.scoped.data.get("roles")))) or "none"
            self.report.add(CAT_IDENTITY, "Login", PASS,
                            "Logged in with a %s-scoped token, the way Rubrik will." % self.scope_kind,
                            found="Roles on the %s scope: %s" % (self.scope_kind, roles), needed_by=needed)
            return True
        self.report.add(
            CAT_IDENTITY, "Login", FAIL,
            "The username and password work, but the account has no role on the system or on its own domain.",
            found="System-scoped and domain-scoped token requests were refused",
            expected="A role assignment on the system, or on the user's domain",
            fix="Assign the account a role on its domain (or on the system), as described in the Rubrik "
                "OpenStack onboarding prerequisites.", needed_by=needed)
        return False

    def _diagnose_bad_credentials(self, unscoped: TokenResult, needed: str) -> None:
        # Only when the value looks like a domain ID, try it as one, to keep failed password attempts to a minimum.
        by_id = None
        if re.fullmatch(r"[0-9a-f]{32}|default", self.args.user_domain):
            by_id = self.keystone.token(None, domain_key="id")
        if by_id is not None and by_id.status == 201:
            self.report.add(
                CAT_IDENTITY, "Login", FAIL, "The domain value is a domain ID, but RSC expects the domain name.",
                found="--user-domain %s matches a domain ID" % self.args.user_domain,
                expected="The name of the user's domain (for example Default)",
                fix="Enter the user's domain name in RSC and rerun this script with that name.", needed_by=needed)
            return
        self.report.add(
            CAT_IDENTITY, "Login", FAIL, "Keystone refused the username, password or domain.",
            found="HTTP %d: %s" % (unscoped.status, unscoped.error),
            expected="Valid credentials for a Keystone v3 user in the given domain",
            fix="Check the username, password and domain name (names are case-sensitive on many clouds).",
            needed_by=needed)

    def check_identity_endpoint(self) -> None:
        # After login, Rubrik sends Keystone calls (regions, projects, domains) to the catalog's identity endpoint
        # for the region and interface, not to the URL entered in RSC. Use the same endpoint here, and check its
        # certificate when it is on another host or port.
        assert self.scoped is not None
        url = identity_endpoint(catalog_services(self.scoped.data), self.args.region, self.args.interface)
        if not url:
            return  # the Region check reports it; keep using the entered URL
        url = self._discover_identity_version(url).rstrip("/")
        if url == self.keystone.auth_url:
            return
        self.identity_url = url
        label = "Keystone catalog endpoint"
        needed = "Add environment, Inventory Refresh"
        if urllib.parse.urlsplit(url).scheme != "https":
            self.report.add(CAT_TLS, "Certificates: " + label, WARNING,
                            "After login, Rubrik calls the catalog's identity endpoint, which uses plain HTTP.",
                            found=url, fix="Register an HTTPS identity endpoint for this region and interface.",
                            needed_by=needed)
            return
        host, port = host_port(url)
        if (host, port) == host_port(self.keystone.auth_url):
            return  # same server as the entered URL, whose certificate is already checked
        self.tls_targets.append((label, host, port))
        status, detail, _ = self._trusted_like_keystone(host, port)
        self.report.add(CAT_TLS, "Certificates: " + label, status,
                        "After login, Rubrik calls the catalog's identity endpoint and trusts it the same way as "
                        "Keystone. Its certificate is %s." % detail, found=url,
                        fix="" if status == PASS else "Serve the identity endpoint with a certificate from the CA "
                                                      "entered in RSC, or with the same certificate as Keystone.",
                        needed_by=needed)

    def _discover_identity_version(self, url: str) -> str:
        """Like Rubrik: a catalog URL without a version is resolved to the first version in its version document."""
        if api_root(url) is not None:
            return url
        try:
            resp = self.transport.request("GET", url)
        except TransportError:
            return url  # Rubrik also falls back to the URL as listed
        first = as_list(as_dict(resp.json().get("versions")).get("values"))[:1]
        links = as_list(first[0].get("links")) if first else []
        return next((str(link["href"]) for link in links if link.get("rel") == "self" and link.get("href")), url)

    def check_keystone_read_and_region(self) -> None:
        assert self.scoped is not None
        region, interface = self.args.region, self.args.interface
        try:
            resp = self.keystone.get(self.scoped.token, self.identity_url + "/regions")
        except TransportError as err:
            self.report.add(CAT_IDENTITY, "Keystone read access", FAIL, "Listing regions failed.", found=str(err),
                            needed_by="Add environment")
            return
        if resp.status != 200:
            self.report.add(CAT_IDENTITY, "Keystone read access", FAIL, "The account cannot list regions.",
                            found="GET /v3/regions returned HTTP %d" % resp.status,
                            expected="HTTP 200", fix="Allow the account to list regions (identity:list_regions).",
                            needed_by="Add environment")
            regions: List[str] = []
        else:
            self.report.add(CAT_IDENTITY, "Keystone read access", PASS, "The account can list regions.",
                            needed_by="Add environment")
            regions = [str(r.get("id", "")) for r in as_list(resp.json().get("regions"))]
        has_identity = identity_endpoint(catalog_services(self.scoped.data), region, interface) is not None
        problems = []
        if regions and region not in regions:
            near = [r for r in regions if r.lower() == region.lower()]
            hint = " Did you mean %s? Region names are case-sensitive." % near[0] if near else ""
            problems.append("Region %s does not exist. Regions: %s.%s" % (region, ", ".join(regions), hint))
        if not has_identity:
            problems.append("Region %s has no %s Keystone endpoint in the catalog." % (region, interface))
        if problems:
            self.report.add(CAT_ENDPOINTS, "Region", FAIL, "The region does not match what Rubrik needs.",
                            found=" ".join(problems),
                            expected="An exact (case-sensitive) region name with a %s identity endpoint" % interface,
                            fix="Use the exact region name from the list, or choose the interface that has a "
                                "Keystone endpoint in that region.", needed_by="Add environment")
        else:
            self.report.add(CAT_ENDPOINTS, "Region", PASS,
                            "Region %s exists and has a %s Keystone endpoint." % (region, interface),
                            needed_by="Add environment")

    def check_projects(self) -> None:
        assert self.scoped is not None
        needed = "Inventory Refresh, Backup, Restore"
        try:
            resp = self.keystone.get(self.scoped.token, self.identity_url + "/auth/projects")
        except TransportError as err:
            self.report.add(CAT_IDENTITY, "Project access", FAIL, "Listing projects failed.", found=str(err),
                            needed_by=needed)
            return
        if resp.status != 200:
            self.report.add(CAT_IDENTITY, "Project access", FAIL, "The account cannot list its projects.",
                            found="GET /v3/auth/projects returned HTTP %d" % resp.status, needed_by=needed)
            return
        listed = [p for p in as_list(resp.json().get("projects")) if p.get("enabled", True)]
        if not listed:
            self.report.add(CAT_IDENTITY, "Project access", FAIL, "The account cannot see any project.",
                            found="0 projects", expected="At least one project with VMs to protect",
                            fix="Give the account a role on the projects Rubrik should protect "
                                "(an inherited role on the domain covers all of them).", needed_by=needed)
            return
        refused = []
        for number, project in enumerate(listed, 1):
            if number % 25 == 0 or number == len(listed):
                self.progress("Getting project tokens: %d of %d projects" % (number, len(listed)))
            result = self.keystone.token({"project": {"id": project.get("id")}}, token_id=self.unscoped_token)
            if result.status == 201:
                self.projects.append(ProjectToken(project.get("id", ""), project.get("name", ""), result.token,
                                                  catalog_services(result.data)))
            else:
                refused.append("%s (HTTP %d)" % (project.get("name") or project.get("id"), result.status))
        if refused and not self.projects:
            self.report.add(CAT_IDENTITY, "Project access", FAIL,
                            "No visible project accepts a project-scoped token, so Rubrik cannot protect any VM.",
                            found="Refused: " + ", ".join(refused),
                            expected="A project-scoped token for the projects Rubrik should protect",
                            fix="Give the account a role on the projects Rubrik should protect "
                                "(an inherited role on the domain covers all of them).", needed_by=needed)
        elif refused:
            self.report.add(CAT_IDENTITY, "Project access", WARNING,
                            "Some visible projects refuse a token. Rubrik skips them, so their VMs will not be "
                            "protected.",
                            found="Refused: " + ", ".join(refused),
                            expected="A project-scoped token for every project the account can see",
                            fix="Give the account a role on each listed project if its VMs should be protected.",
                            needed_by=needed)
        else:
            self.report.add(CAT_IDENTITY, "Project access", PASS,
                            "All %d visible projects accept a project-scoped token." % len(self.projects),
                            needed_by=needed)

    def check_domains(self) -> None:
        # Rubrik lists the account's domains when the environment is added and on every inventory refresh.
        assert self.scoped is not None
        needed = "Add environment, Inventory Refresh"
        try:
            resp = self.keystone.get(self.scoped.token, self.identity_url + "/auth/domains")
        except TransportError as err:
            self.report.add(CAT_IDENTITY, "Domain access", FAIL, "Listing domains failed.", found=str(err),
                            needed_by=needed)
            return
        if resp.status != 200:
            self.report.add(CAT_IDENTITY, "Domain access", FAIL, "The account cannot list its domains.",
                            found="GET /v3/auth/domains returned HTTP %d" % resp.status,
                            expected="HTTP 200 (the list may be empty)",
                            fix="Allow the account to list its domains (identity:get_auth_domains).",
                            needed_by=needed)
        else:
            self.report.add(CAT_IDENTITY, "Domain access", PASS, "The account can list its domains.",
                            needed_by=needed)

    # ---- 7. API Endpoints ----

    def check_catalog(self) -> None:
        region, interface = self.args.region, self.args.interface
        catalog = self.projects[0].catalog
        missing, notes, fails = [], [], []
        for kind in ("compute", "image", "network", "block-storage"):
            prefix_service, prefix_url = pick_endpoint(catalog, kind, region, interface, exact=False)
            exact_service, exact_url = pick_endpoint(catalog, kind, region, interface, exact=True)
            label = SERVICE_LABEL[kind]
            if prefix_url is None and exact_url is None:
                missing.append(label)
                continue
            if prefix_url is None:
                fails.append("%s is registered as type '%s' with name '%s', which Rubrik does not recognize. "
                             "Register the service as type 'volumev3', or give it a name that starts with "
                             "'cinder'."
                             % (label, exact_service.get("type"), exact_service.get("name")))
                self.lookup_failed.add(kind)
                continue
            self.service_urls[kind] = self.overrides.get(kind) or prefix_url
            if exact_url is not None and exact_url != prefix_url:
                notes.append("%s: the catalog has more than one endpoint for this service (%s and %s)."
                             % (label, prefix_url, exact_url))
            matching = [s for s in catalog if matches_prefix(kind, s) or matches_exact(kind, s)]
            count = len(matching)
            urls = {e.get("url") for s in matching for e in s.get("endpoints") or []
                    if e.get("interface") == interface and endpoint_region(e) == region}
            if count > 1 and len(urls) > 1:  # aliases of one endpoint resolve the same way, so they are harmless
                notes.append("%s: %d catalog services match; the first one (%s) is used."
                             % (label, count, prefix_service.get("name") or prefix_service.get("type")))
            if kind == "compute" and any("legacy" in ((s.get("type") or "") + (s.get("name") or "")).lower()
                                         for s in catalog if matches_prefix(kind, s)):
                notes.append("A legacy compute service is in the catalog; make sure it is not listed first.")
        if missing:
            self.report.add(CAT_ENDPOINTS, "Region and services", FAIL,
                            "Required services have no %s endpoint in region %s." % (interface, region),
                            found="Missing: " + ", ".join(missing),
                            expected="Nova, Glance, Neutron and Cinder endpoints in the region (they may be empty)",
                            fix="Register the missing endpoints in that region, or choose the interface that has "
                                "them.", needed_by="Inventory Refresh")
        else:
            self.report.add(CAT_ENDPOINTS, "Region and services", PASS,
                            "Nova, Glance, Neutron and Cinder all have %s endpoints in %s." % (interface, region),
                            needed_by="Add environment, Inventory Refresh")
        if fails:
            self.report.add(CAT_ENDPOINTS, "Service lookup", FAIL, "A service cannot be found by inventory refresh.",
                            found=" ".join(fails), needed_by="Add environment, Inventory Refresh")
        elif notes:
            self.report.add(CAT_ENDPOINTS, "Service lookup", WARNING,
                            "Services are found, but the catalog has duplicates or aliases.", found=" ".join(notes),
                            fix="Remove duplicate or legacy catalog entries so every workflow uses the same "
                                "endpoint.", needed_by="Inventory Refresh, Restore")
        elif not missing:
            self.report.add(CAT_ENDPOINTS, "Service lookup", PASS, "Each service resolves to one endpoint.",
                            needed_by="Add environment, Inventory Refresh")

    def check_overrides(self) -> None:
        if not self.overrides:
            return
        assert self.scoped is not None
        region = self.args.region
        scoped_catalog = catalog_services(self.scoped.data)
        project = self.projects[0]
        for kind, override in sorted(self.overrides.items()):
            label = SERVICE_LABEL[kind]
            service = next((s for s in scoped_catalog if matches_exact(kind, s)), None)
            urls = [e.get("url", "") for e in (service or {}).get("endpoints") or [] if endpoint_region(e) == region]
            if service is None or not urls:
                templated = any(project.project_id in (e.get("url") or "")
                                for s in project.catalog if matches_exact(kind, s)
                                for e in s.get("endpoints") or [] if endpoint_region(e) == region)
                hint = (" The %s endpoint URL contains the project ID, and RSC does not accept an override for "
                        "such an endpoint. Remove the override." % label) if templated else ""
                self.report.add(CAT_ENDPOINTS, "Endpoint override: " + kind, FAIL,
                                "RSC will reject this override.", found=override,
                                expected="A %s service in region %s" % (label, region), fix=hint.strip() or
                                "Remove the override or register the service in the region.",
                                needed_by="Add environment")
            elif not any(url.startswith(override) for url in urls):
                self.report.add(CAT_ENDPOINTS, "Endpoint override: " + kind, FAIL,
                                "RSC will reject this override.", found=override,
                                expected="A prefix of one of: " + ", ".join(urls),
                                fix="Use a URL that the catalog endpoint starts with.", needed_by="Add environment")
            elif kind in ("compute", "block-storage") and api_root(override) is None:
                self.report.add(CAT_ENDPOINTS, "Endpoint override: " + kind, WARNING,
                                "The override has no API version. RSC uses it as is, without looking up the "
                                "version, so API calls to it will fail.", found=override,
                                expected="A URL that includes the API version, for example %s"
                                         % ("https://nova.example.com:8774/v2.1" if kind == "compute"
                                            else "https://cinder.example.com:8776/v3"),
                                fix="Add the API version to the override.",
                                needed_by="Add environment, Inventory Refresh")
            else:
                self.report.add(CAT_ENDPOINTS, "Endpoint override: " + kind, PASS,
                                "The override matches the catalog. RSC uses it as is for every project.",
                                found=override, needed_by="Add environment, Inventory Refresh")

    # ---- 6. SSL/TLS ----

    def check_keystone_tls(self) -> Optional[str]:
        """Adds the Keystone certificate finding and returns its status (None for a non-HTTPS URL)."""
        url = self.args.auth_url
        if urllib.parse.urlsplit(url).scheme != "https":  # urlsplit lowercases the scheme, like the URL check
            return None
        host, port = host_port(url)
        self.tls_targets.append(("Keystone", host, port))
        if self.args.cacert:
            result = tls_probe(host, port, self.timeout, cafile=self.args.cacert)
            if result.ok:
                self.report.add(CAT_TLS, "Certificates: Keystone", PASS,
                                "Keystone's certificate is signed by the CA you supplied and is valid.",
                                needed_by="Add environment")
            else:
                self.report.add(CAT_TLS, "Certificates: Keystone", FAIL,
                                "Keystone's certificate does not validate against the CA you supplied.",
                                found=result.error, expected="A valid, unexpired certificate signed by the CA",
                                fix="Enter the CA that signed Keystone's certificate in RSC (and here), or renew "
                                    "the certificate.", needed_by="Add environment, Inventory Refresh")
        else:
            result = tls_probe(host, port, self.timeout)
            self._keystone_tls = result
            if result.ok:
                self.report.add(CAT_TLS, "Certificates: Keystone", PASS,
                                "No CA supplied: Rubrik will trust the certificate Keystone presents when the "
                                "environment is added.", needed_by="Add environment")
            else:
                self.report.add(CAT_TLS, "Certificates: Keystone", FAIL,
                                "Keystone's certificate could not be downloaded.", found=result.error,
                                fix="Check that the host and port serve HTTPS from this network.",
                                needed_by="Add environment")
        return self.report.findings[-1].status  # every branch above adds exactly one finding

    def _trusted_like_keystone(self, host: str, port: int) -> Tuple[str, str, TlsResult]:
        """Checks an endpoint Rubrik trusts the same way as Keystone: against the CA if one was entered, otherwise
        through the certificate Keystone presented. Returns (status, detail, TLS result)."""
        if self.args.cacert:
            result = tls_probe(host, port, self.timeout, cafile=self.args.cacert)
            status = PASS if result.ok else FAIL
            detail = "signed by the CA you supplied" if result.ok else "not signed by the CA you supplied"
            if not result.ok:
                reachable = tls_probe(host, port, self.timeout)
                if reachable.ok:
                    result = reachable  # served over TLS; only the CA does not match
                else:
                    detail = "unreachable over TLS: " + reachable.error
            return status, detail, result
        keystone_tls: Optional[TlsResult] = getattr(self, "_keystone_tls", None)
        keystone_chain = keystone_tls.chain_der if keystone_tls else []
        keystone_leaf = keystone_tls.leaf_der if keystone_tls else b""
        result = tls_probe(host, port, self.timeout)
        if result.ok and keystone_leaf and result.leaf_der == keystone_leaf:
            return PASS, "the same certificate as Keystone", result
        if result.ok and keystone_chain:
            pems = "".join(ssl.DER_cert_to_PEM_cert(der) for der in keystone_chain)
            verified = tls_probe(host, port, self.timeout, cadata=pems)
            if verified.ok:
                return PASS, "trusted through Keystone's certificate chain", result
            return FAIL, "not trusted through Keystone's certificate chain", result
        if result.ok:
            return WARNING, "different from Keystone's, and this Python version cannot compare chains", result
        return FAIL, "unreachable over TLS: " + result.error, result

    def check_service_tls(self) -> None:
        project_ids = {p.project_id for p in self.projects}
        for kind, url in sorted(self.service_urls.items()):
            label = SERVICE_LABEL[kind]
            if urllib.parse.urlsplit(url).scheme != "https":
                self.report.add(CAT_TLS, "Certificates: " + label, WARNING, "The endpoint uses plain HTTP.",
                                found=url, fix="Use an HTTPS endpoint.", needed_by="Inventory Refresh")
                continue
            host, port = host_port(url)
            self.tls_targets.append((label, host, port))
            templated = any(pid and pid in url for pid in project_ids) and kind not in self.overrides
            if not templated:
                self.pinned_kinds.add(kind)
                result = tls_probe(host, port, self.timeout)
                if result.ok:
                    self.report.add(CAT_TLS, "Certificates: " + label, PASS,
                                    "Rubrik will save this endpoint's certificate when the environment is added.",
                                    found=url, needed_by="Add environment, Inventory Refresh")
                else:
                    self.report.add(CAT_TLS, "Certificates: " + label, FAIL,
                                    "The endpoint's certificate could not be downloaded.",
                                    found="%s: %s" % (url, result.error), needed_by="Add environment")
                continue
            # The URL contains the project ID, so Rubrik trusts it the same way as Keystone.
            status, detail, result = self._trusted_like_keystone(host, port)
            fix ="" if status == PASS else ("Enter the CA that signed this endpoint's certificate in RSC (and pass it "
                                             "here with --cacert), or serve it with a certificate from the same CA as "
                                             "Keystone.")
            if status == FAIL and result.ok and self.baseline["trusts_cluster_certificates"]:
                # This Rubrik version also trusts CA certificates added to the cluster's trusted certificates.
                status = WARNING
                fix += " Alternatively, add that CA to the Rubrik cluster's trusted certificates."
                # The certificate is already reported; the version and read checks skip the CA so they still test
                # the API and the account's permissions.
                self.pinned_kinds.add(kind)
            self.report.add(
                CAT_TLS, "Certificates: " + label, status,
                "The endpoint URL contains the project ID, so Rubrik trusts it the same way as Keystone. "
                "Its certificate is %s." % detail, found=url, fix=fix, needed_by="Inventory Refresh")

    def _check_protocol(self, targets: List[Tuple[str, str, int]]) -> None:
        no_tls12 = []
        for label, host, port in targets:
            if tls_probe(host, port, self.timeout, tls12_only=True).ok:
                continue
            default = tls_probe(host, port, self.timeout)
            how = "only newer TLS works" if default.ok else "no TLS connection: " + default.error
            no_tls12.append("%s (%s:%d, %s)" % (label, host, port, how))
        if no_tls12:
            self.report.add(CAT_TLS, "Protocol", WARNING, "Some endpoints do not accept TLS 1.2.",
                            found=", ".join(no_tls12), expected="TLS 1.2 enabled on every endpoint",
                            fix="Rubrik clusters use TLS 1.2 by default. Enable TLS 1.2 on these endpoints, or "
                                "contact Rubrik Support before onboarding.", needed_by="Add environment, "
                            "Inventory Refresh")
        elif targets:
            self.report.add(CAT_TLS, "Protocol", PASS,
                            "TLS 1.2 works on: " + ", ".join(t[0] for t in targets) + ".",
                            needed_by="Add environment, Inventory Refresh")

    # ---- 8. Versions ----

    def check_versions(self) -> None:
        project = self.projects[0]
        floors = [("compute", "v2.1", self.baseline["nova_min_microversion"]),
                  ("block-storage", "v3", self.baseline["cinder_min_microversion"])]
        problems, found = [], []
        for kind, version_id, floor in floors:
            url = self.service_urls.get(kind)
            if not url:
                continue
            if kind == "block-storage":
                url = cinder_v3(url)
            root = api_root(url)
            label = SERVICE_LABEL[kind]
            if root is None:
                # Rubrik reads the version from Keystone-style version documents only, which Nova and Cinder do
                # not serve, so it calls a URL without a version as listed and those calls fail.
                problems.append("%s: the catalog URL %s has no API version (for example /v2.1 or /v3)" % (label, url))
                continue
            try:
                resp = self.transport.request("GET", root, headers={"X-Auth-Token": project.token},
                                              trust_ca=self._trust_ca(kind))
                if 300 <= resp.status < 400:  # some proxies redirect /v3/ to /v3
                    root = root.rstrip("/")
                    resp = self.transport.request("GET", root, headers={"X-Auth-Token": project.token},
                                                  trust_ca=self._trust_ca(kind))
            except TransportError as err:
                problems.append("%s: %s" % (label, err))
                continue
            maximum = max_microversion(resp.json(), version_id)
            if maximum is None:
                problems.append("%s: no %s version information at %s (HTTP %d)" % (label, version_id, root,
                                                                                  resp.status))
            elif version_tuple(maximum or "0") < version_tuple(floor):
                problems.append("%s: maximum microversion %s is below %s" % (label, maximum or "none", floor))
            else:
                found.append("%s max %s (needs %s)" % (label, maximum, floor))
        if problems:
            self.report.add(CAT_VERSIONS, "Minimum API versions", FAIL,
                            "The cloud does not support the API versions Rubrik sends.", found="; ".join(problems),
                            expected="Nova %s and Cinder %s or later" % (floors[0][2], floors[1][2]),
                            fix="Upgrade the OpenStack services, or check that the catalog points at the v2.1 "
                                "compute and v3 block-storage APIs.", needed_by="Inventory Refresh")
        elif found:
            self.report.add(CAT_VERSIONS, "Minimum API versions", PASS, "; ".join(found) + ".",
                            needed_by="Inventory Refresh")

    # ---- 2-5. Read access ----

    def _trust_ca(self, kind: str) -> bool:
        # Rubrik saves the certificate of each endpoint without the project ID in its URL, whatever CA was entered,
        # so the CA only applies to Keystone and to endpoints whose URL contains the project ID. Saved certificates
        # belong to one service's endpoint, so two services behind one host and port are still trusted separately.
        return kind not in self.pinned_kinds

    def _read(self, kind: str, url: str, token: str,
              extra: Optional[Dict[str, str]] = None) -> Tuple[Optional[int], dict, str]:
        headers = {"X-Auth-Token": token}
        headers.update(extra or {})
        try:
            resp = self.transport.request("GET", url, headers=headers, trust_ca=self._trust_ca(kind))
        except TransportError as err:
            return None, {}, self.redactor.scrub(str(err))
        return resp.status, resp.json(), resp.short_body(self.redactor.scrub)

    @staticmethod
    def _why(status: Optional[int], body: str) -> str:
        return "unreachable: %s" % body if status is None else "HTTP %d" % status

    def _project_url(self, project: ProjectToken, kind: str) -> Optional[str]:
        # Each project's catalog is resolved separately, so endpoints with the project ID in the URL are right.
        if kind not in self.service_urls:
            return None
        if kind in self.overrides:
            return self.overrides[kind]
        _, url = pick_endpoint(project.catalog, kind, self.args.region, self.args.interface, exact=False)
        return url or self.service_urls[kind]

    def check_reads(self) -> None:
        nova_h = {"X-OpenStack-Nova-API-Version": self.baseline["nova_min_microversion"],
                  "OpenStack-API-Version": "compute " + self.baseline["nova_min_microversion"]}
        cinder_h = {"OpenStack-API-Version": "volume " + self.baseline["cinder_min_microversion"]}
        failures: Dict[str, List[str]] = {"compute": [], "block-storage": [], "network": [], "image": []}
        unchecked: List[str] = []

        unreachable: set = set()  # services that hit a network error; not called again, so a run stays short
        skipped = -1

        def get(kind: str, url: str, token: str, extra: Optional[Dict[str, str]] = None):
            if kind in unreachable:
                return skipped, {}, ""
            status, data, body = self._read(kind, url, token, extra)
            if status is None:
                unreachable.add(kind)
            return status, data, body

        def record(kind: str, project: ProjectToken, what: str, status: Optional[int], body: str) -> bool:
            if status == skipped:
                return False
            if status is not None and 200 <= status < 300:
                return True
            if status == 406:  # the microversion Rubrik sends is not supported: a version problem, not a permission
                reason = "HTTP 406, API version not supported (see Minimum API versions)"
            else:
                reason = "unreachable: %s" % body if status is None else "HTTP %d %s" % (status, body[:120])
            failures[kind].append("%s in %s: %s" % (what, project.project_name or project.project_id, reason))
            return False

        for number, project in enumerate(self.projects, 1):
            if number % 10 == 0 or number == len(self.projects):
                self.progress("Checking read access: %d of %d projects" % (number, len(self.projects)))
            token = project.token
            nova, cinder, neutron, glance = (self._project_url(project, kind)
                                             for kind in ("compute", "block-storage", "network", "image"))
            if nova:
                status, data, body = get("compute", nova.rstrip("/") + "/servers/detail?limit=1", token, nova_h)
                if record("compute", project, "list servers", status, body):
                    servers = as_list(data.get("servers"))
                    if servers:
                        sid = servers[0].get("id")
                        status, _, body = get("compute", "%s/servers/%s/os-interface" % (nova.rstrip("/"), sid),
                                              token, nova_h)
                        record("compute", project, "list server interfaces", status, body)
                    elif not unchecked:
                        unchecked.append("listing server interfaces (no VM found in at least one project)")
                status, data, body = get("compute", nova.rstrip("/") + "/os-keypairs", token, nova_h)
                if record("compute", project, "list key pairs", status, body):
                    pairs = as_list(data.get("keypairs"))
                    if pairs:
                        name = urllib.parse.quote(str(as_dict(pairs[0].get("keypair")).get("name") or ""), safe="")
                        if name:
                            status, _, body = get("compute", "%s/os-keypairs/%s" % (nova.rstrip("/"), name), token,
                                                  nova_h)
                            record("compute", project, "show key pair", status, body)
                status, _, body = get("compute", nova.rstrip("/") + "/flavors/detail?limit=1", token, nova_h)
                record("compute", project, "list flavors", status, body)
                status, _, body = get("compute", nova.rstrip("/") + "/os-availability-zone", token, nova_h)
                record("compute", project, "list availability zones", status, body)
            if cinder:
                base = cinder_v3(cinder).rstrip("/")
                status, _, body = get("block-storage", base + "/volumes/detail?limit=1", token, cinder_h)
                record("block-storage", project, "list volumes", status, body)
                status, _, body = get("block-storage", base + "/types", token, cinder_h)
                record("block-storage", project, "list volume types", status, body)
            if neutron:
                base = with_suffix(neutron, "/v2.0")
                status, _, body = get("network", base + "/networks?limit=1", token)
                record("network", project, "list networks", status, body)
                status, _, body = get("network", base + "/security-groups?limit=1", token)
                record("network", project, "list security groups", status, body)
            if glance:
                status, _, body = get("image", with_suffix(glance, "/v2") + "/images?limit=1", token)
                record("image", project, "list images", status, body)
        for kind in unreachable:
            failures[kind].append("stopped calling this service after its first network error")

        rows = [("compute", CAT_COMPUTE, "Nova read access",
                 "servers, server interfaces, key pairs, flavors and availability zones"),
                ("block-storage", CAT_STORAGE, "Cinder read access", "volumes and volume types"),
                ("network", CAT_NETWORK, "Neutron read access", "networks and security groups"),
                ("image", CAT_IMAGE, "Glance read access", "images")]
        for kind, category, check, what in rows:
            needed = "Inventory Refresh, Backup" if kind == "block-storage" else "Inventory Refresh"
            if kind in self.lookup_failed:
                self.report.add(category, check, NOT_CHECKED,
                                "Inventory refresh cannot find this service, see Service lookup.")
            elif kind not in self.service_urls:
                self.report.add(category, check, NOT_CHECKED, "No endpoint found, see Region and services.")
            elif failures[kind]:
                self.report.add(category, check, FAIL,
                                "Inventory refresh lists %s in every project, so each project must allow it." % what,
                                found="; ".join(failures[kind]),
                                expected="HTTP 200 for each list call in every project",
                                fix="Grant the account read access to %s in these projects. HTTP 403 means a "
                                    "policy denies it; HTTP 406 means the API version is too old (see Minimum API "
                                    "versions)." % what, needed_by=needed)
            else:
                note = ""
                if kind == "compute" and unchecked:
                    note = " Not checked: " + unchecked[0] + "."
                self.report.add(category, check, PASS,
                                "Listed %s in every accessible project (%d).%s" % (what, len(self.projects), note),
                                needed_by=needed)

    # ---- 4. Proxy networking ----

    def check_proxy_networking(self) -> None:
        args = self.args
        if not (args.proxy_project or args.proxy_network or args.proxy_security_group):
            self.report.add(CAT_NETWORK, "Proxy networking", NOT_CHECKED,
                            "Proxy VM settings were not given (--proxy-project, --proxy-network, "
                            "--proxy-security-group).")
            return
        needed = "Proxy VM, Backup, Restore"
        if not (args.proxy_project and args.proxy_network and args.proxy_security_group):
            self.report.add(CAT_NETWORK, "Proxy networking", NOT_CHECKED,
                            "Give all three of --proxy-project, --proxy-network and --proxy-security-group.")
            return
        # Project names are unique only within a domain, so a name can match projects in several domains.
        matches = ([p for p in self.projects if p.project_id == args.proxy_project]
                   or [p for p in self.projects if p.project_name == args.proxy_project])
        if len(matches) > 1:
            self.report.add(CAT_NETWORK, "Proxy networking", FAIL, "More than one project has the proxy project name.",
                            found="Projects named %s: %s" % (args.proxy_project,
                                                             ", ".join(p.project_id for p in matches)),
                            fix="Pass the project ID with --proxy-project.", needed_by=needed)
            return
        if not matches:
            self.report.add(CAT_NETWORK, "Proxy networking", FAIL, "The proxy project is not accessible.",
                            found="Project %s" % args.proxy_project,
                            fix="Use a project the account has a role on.", needed_by=needed)
            return
        project = matches[0]
        neutron = self._project_url(project, "network")
        if not neutron:
            self.report.add(CAT_NETWORK, "Proxy networking", NOT_CHECKED,
                            "No Neutron endpoint found, see Region and services.")
            return
        base = with_suffix(neutron, "/v2.0")
        problems: List[str] = []
        warnings: List[str] = []
        net = self._find_one(base, "networks", args.proxy_network, project.project_id, project.token, problems)
        if net is not None:
            if net.get("status") != "ACTIVE":
                problems.append("network %s is %s, not ACTIVE" % (args.proxy_network, net.get("status")))
            net_id = urllib.parse.quote(str(net.get("id", "")), safe="")
            status, data, body = self._read("network", base + "/subnets?network_id=" + net_id, project.token)
            # The proxy VM gets an IPv4 address by DHCP, so IPv6 subnets do not count.
            dhcp_v4 = {s.get("id") for s in as_list(data.get("subnets"))
                       if s.get("enable_dhcp") and s.get("ip_version", 4) == 4}
            if status != 200:
                problems.append("cannot list the network's subnets (%s)" % self._why(status, body))
                warnings.append("free IP addresses could not be checked")
            elif not dhcp_v4:
                problems.append("no IPv4 subnet on network %s has DHCP enabled" % args.proxy_network)
            else:
                status, data, _ = self._read("network", base + "/network-ip-availabilities/" + net_id, project.token)
                if status == 200:
                    # Network totals also count IPv6 subnets, which can hide a full IPv4 DHCP subnet.
                    avail = as_dict(data.get("network_ip_availability"))
                    per_subnet = as_list(avail.get("subnet_ip_availability"))
                    pools = [p for p in per_subnet if p.get("subnet_id") in dhcp_v4] if per_subnet else [avail]
                    if not any(int(p.get("total_ips") or 0) - int(p.get("used_ips") or 0) > 0 for p in pools):
                        problems.append("no IPv4 DHCP subnet on network %s has free IP addresses"
                                        % args.proxy_network)
                else:
                    warnings.append("free IP addresses could not be checked (usually needs an admin role)")
        group = self._find_one(base, "security-groups", args.proxy_security_group, project.project_id, project.token,
                               problems)
        ports = self.baseline["proxy_agent_ports"]
        port_range = "TCP %d-%d" % (ports[0], ports[-1])
        if group is not None:
            if not all(self._allows_port(group, port) for port in ports):
                problems.append("security group %s does not allow inbound %s from outside the group"
                                % (args.proxy_security_group, port_range))
        if problems:
            self.report.add(CAT_NETWORK, "Proxy networking", FAIL, "The proxy network settings need changes.",
                            found="; ".join(problems + warnings),
                            expected="An ACTIVE network with an IPv4 DHCP subnet and free IPs, and a security group "
                                     "that allows %s inbound from the Rubrik cluster" % port_range,
                            fix="Fix the items listed, or choose a different proxy network or security group.",
                            needed_by=needed)
        elif warnings:
            self.report.add(CAT_NETWORK, "Proxy networking", WARNING, "The proxy network looks usable.",
                            found="; ".join(warnings), fix="Confirm the subnet has free IP addresses.",
                            needed_by=needed)
        else:
            self.report.add(CAT_NETWORK, "Proxy networking", PASS,
                            "Network is ACTIVE with DHCP and free IPs; the security group allows %s. "
                            "Make sure the rule's source includes the Rubrik cluster." % port_range, needed_by=needed)

    def _find_one(self, base: str, collection: str, value: str, project_id: str, token: str,
                  problems: List[str]) -> Optional[dict]:
        """Finds a network or security group by ID or name, as seen from the proxy project.

        An admin token sees every project's resources, so a name such as "default" can match many. Security groups
        must belong to the proxy project; a network may also be a shared network owned by another project.
        """
        key = collection.replace("-", "_")
        for field_name in ("id", "name"):
            status, data, body = self._read("network", "%s/%s?%s=%s" % (base, collection, field_name,
                                                                        urllib.parse.quote(value)), token)
            if status != 200:
                problems.append("cannot list %s (%s)" % (collection, self._why(status, body)))
                return None
            items = as_list(data.get(key))
            usable = [i for i in items if i.get("project_id", i.get("tenant_id")) == project_id
                      or (collection == "networks" and i.get("shared"))]
            if len(usable) == 1:
                return usable[0]
            if len(usable) > 1:
                problems.append("%d %s are named %s; use the ID" % (len(usable), collection, value))
                return None
            if items:
                problems.append("%s %s belongs to another project; use one owned by the proxy project%s"
                                % (collection.rstrip("s"), value,
                                   " or a shared network" if collection == "networks" else ""))
                return None
        problems.append("%s %s is not visible to the account" % (collection.rstrip("s"), value))
        return None

    @staticmethod
    def _allows_port(group: dict, port: int) -> bool:
        for rule in group.get("security_group_rules") or []:
            if rule.get("direction") != "ingress" or rule.get("ethertype", "IPv4") != "IPv4":
                continue
            protocol = rule.get("protocol")
            if protocol is not None and str(protocol).lower() not in ("tcp", "6", "any"):
                continue
            # A remote security group admits only its member ports, which the Rubrik cluster is not. A remote address
            # group is a list of CIDRs and can include the cluster, like a CIDR source.
            if rule.get("remote_group_id"):
                continue
            low, high = rule.get("port_range_min"), rule.get("port_range_max")
            if low is None or (int(low) <= port <= int(high if high is not None else low)):
                return True
        return False


# --------------------------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------------------------


def build_report_json(report: Report, meta: dict) -> dict:
    return {
        "metadata": meta,
        "summary": {"verdict": report.verdict(), "score": report.score(), "counts": report.counts()},
        # needed_by is internal (which workflow a check maps to) and is not part of the customer report.
        "findings": [{k: v for k, v in asdict(f).items() if k != "needed_by"} for f in report.findings],
    }


HTML_STYLE = """
body{font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:2rem;color:#1f2933}
h1{font-size:1.5rem}table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border:1px solid #d9dee3;padding:.45rem .6rem;text-align:left;vertical-align:top}
th{background:#f3f5f7}.Pass{color:#11703b}.Warning{color:#9a5b00}.Fail{color:#b42318}
.Not{color:#5f6b7a}.badge{font-weight:600;white-space:nowrap}.verdict{font-size:1.2rem;font-weight:700}
.meta td{border:none;padding:.15rem .6rem .15rem 0}
"""


def render_html(data: dict) -> str:
    esc = html.escape
    summary, meta = data["summary"], data["metadata"]
    verdict_class = "Pass" if summary["verdict"] == "Ready" else "Fail"
    counts = summary["counts"]
    rows = []
    for f in data["findings"]:
        css = f["status"].split()[0]
        docs = '<a href="%s">Docs</a>' % esc(f["docs"]) if f["docs"] else ""
        rows.append("<tr><td>%s</td><td>%s</td><td class='badge %s'>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td><td>%s</td></tr>"
                    % (esc(f["category"]), esc(f["check"]), css, esc(f["status"]), esc(f["summary"]),
                       esc(f["found"]), esc(f["expected"]), esc(f["fix"]), docs))
    meta_rows = "".join("<tr><td><b>%s</b></td><td>%s</td></tr>" % (esc(k), esc(str(v))) for k, v in meta.items())
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>OpenStack readiness report</title>"
            "<style>%s</style></head><body><h1>Rubrik OpenStack pre-onboarding report</h1>"
            "<p class='verdict %s'>%s &middot; readiness score %d/100</p>"
            "<p>%d Pass &middot; %d Warning &middot; %d Fail &middot; %d Not checked</p>"
            "<table class='meta'>%s</table><br><table><tr><th>Category</th><th>Check</th><th>Status</th>"
            "<th>Summary</th><th>Found</th><th>Expected</th><th>Fix</th><th></th></tr>%s</table>"
            "</body></html>"
            % (HTML_STYLE, verdict_class, esc(summary["verdict"]), summary["score"], counts[PASS], counts[WARNING],
               counts[FAIL], counts[NOT_CHECKED], meta_rows, "".join(rows)))


def print_console(data: dict) -> None:
    for f in data["findings"]:
        print("[%-11s] %s / %s: %s" % (f["status"].upper(), f["category"], f["check"], f["summary"]))
        if f["status"] in (WARNING, FAIL):
            if f["found"]:
                print("              Found: " + f["found"])
            if f["fix"]:
                print("              Fix:   " + f["fix"])
    s = data["summary"]
    print("\nVerdict: %s (readiness score %d/100)" % (s["verdict"], s["score"]))


# --------------------------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------------------------


def parse_override(value: str) -> Tuple[str, str]:
    kind, sep, url = value.partition("=")
    kind, url = kind.strip().lower(), url.strip()
    if not sep or kind not in EXACT_TYPES or not url:
        raise argparse.ArgumentTypeError("use TYPE=URL with TYPE one of: " + ", ".join(EXACT_TYPES))
    if url_problem(url):
        raise argparse.ArgumentTypeError("%s is not a full URL such as https://nova.example.com:8774/v2.1" % url)
    return kind, url


def ask(question: str, default: Optional[str] = None, choices: Optional[Tuple[str, ...]] = None,
        required: bool = True, check=None) -> str:
    """Prompts until the answer is valid. Enter accepts the default, or skips an optional value."""
    hint = (" [%s]" % "/".join(choices) if choices else "") + (" (default %s)" % default if default else "")
    while True:
        try:
            answer = input("%s%s: " % (question, hint)).strip()
        except EOFError:
            raise SystemExit("\nInput ended before all required values were entered.") from None
        if not answer:
            if default is not None:
                return default
            if not required:
                return ""
            print("  This value is required.")
            continue
        if choices and answer not in choices:
            print("  Enter one of: " + ", ".join(choices))
            continue
        problem = check(answer) if check else None
        if problem:
            print("  " + problem)
            continue
        return answer


def url_problem(url: str) -> Optional[str]:
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # raises ValueError for a malformed port
    except ValueError:
        return "%s is not a valid URL (check the host and port)." % url
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "Enter a full URL such as https://keystone.example.com:5000/v3"
    return None


def cacert_problem(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return "File not found: " + path
    try:
        ssl.create_default_context().load_verify_locations(cafile=path)
    except (ssl.SSLError, OSError, ValueError):
        return "Not a PEM CA certificate file: " + path
    return None


def baseline_row(version: str, baseline: dict) -> Optional[str]:
    """Returns the newest baseline row at or below the given version; the last row also covers every later version."""
    wanted = version_tuple(version)
    if not wanted:
        return None
    rows = [row for row in baseline["cdm_versions"] if version_tuple(row) <= wanted]
    return max(rows, key=version_tuple) if rows else None


def latest_row(baseline: dict) -> str:
    """The newest baseline row; used when no Rubrik version is given."""
    return max(baseline["cdm_versions"], key=version_tuple)


def version_problem(version: str, baseline: dict) -> Optional[str]:
    if not version_tuple(version):
        return "Enter a version such as 9.7.2"
    if baseline_row(version, baseline) is None:
        return "Versions older than %s are not supported." % min(baseline["cdm_versions"], key=version_tuple)
    return None


def prompt_for_missing(args: argparse.Namespace, baseline: dict) -> None:
    """Asks for every required value not given as a flag. With no required flag, also asks for unset optional ones."""
    interactive = not any((args.auth_url, args.username, args.user_domain, args.region))
    if interactive:
        print("Enter the values exactly as you will enter them in RSC.\n")
    if not args.auth_url:
        args.auth_url = ask("Keystone URL (for example https://keystone.example.com:5000/v3)", check=url_problem)
    if not args.username:
        args.username = ask("Service account username")
    if not args.user_domain:
        args.user_domain = ask("Domain name of the service account (for example Default)")
    if not args.region:
        args.region = ask("Region (case-sensitive)")
    if interactive:  # optional values given as flags are kept, not asked again
        if not args.interface:
            args.interface = ask("Endpoint interface", default="public", choices=INTERFACES)
        if not args.cacert:
            args.cacert = ask("CA certificate file you will enter in RSC (press Enter to skip)", required=False,
                              check=cacert_problem) or None
        if not args.cdm_version:
            args.cdm_version = ask("Rubrik cluster version (press Enter for the latest)", required=False,
                                   check=lambda v: version_problem(v, baseline)) or None
        proxy_given = args.proxy_project or args.proxy_network or args.proxy_security_group
        if not proxy_given and ask("Check the proxy VM network settings?", default="n", choices=("y", "n")) == "y":
            args.proxy_project = ask("Proxy VM project (name or ID)")
            args.proxy_network = ask("Proxy VM network (name or ID)")
            args.proxy_security_group = ask("Proxy VM security group (name or ID)")
        print()
    args.interface = args.interface or "public"
    # Values given as flags are checked here, before the password prompt.
    problem = (url_problem(args.auth_url) or (args.cacert and cacert_problem(args.cacert))
               or (args.cdm_version and version_problem(args.cdm_version, baseline)))
    if problem:
        raise SystemExit("Error: " + problem)
    # No version given: assume the latest one, i.e. the newest baseline row.
    args.baseline_row = baseline_row(args.cdm_version, baseline) if args.cdm_version else latest_row(baseline)


def parse_args(argv: Optional[List[str]], baseline: dict) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only check that an OpenStack environment is ready to be added to Rubrik. Run it with no "
                    "arguments to be prompted for each value. Missing required values are always prompted for; "
                    "optional values are only asked for when no required value is given as a flag. The password is "
                    "always prompted for (hidden); it is never a command-line flag and never read from an environment "
                    "variable.")
    parser.add_argument("--auth-url", help="Keystone v3 URL, exactly as entered in RSC")
    parser.add_argument("--username", help="Service account username")
    parser.add_argument("--user-domain", help="Name of the user's domain, as entered in RSC")
    parser.add_argument("--region", help="Region, exactly as entered in RSC")
    parser.add_argument("--interface", choices=INTERFACES, help="Endpoint interface (default public)")
    parser.add_argument("--cacert", help="PEM file with the CA certificate entered in RSC")
    parser.add_argument("--cdm-version", help="Rubrik cluster version, for example 9.6.3 or 9.7.2 (default: the "
                                              "latest, currently %s and later)" % latest_row(baseline))
    parser.add_argument("--endpoint-override", action="append", type=parse_override, metavar="TYPE=URL",
                        help="Endpoint override entered in RSC; TYPE is compute, image, network or block-storage")
    parser.add_argument("--proxy-project", help="Project for the Rubrik proxy VM (name or ID)")
    parser.add_argument("--proxy-network", help="Network for the proxy VM (name or ID)")
    parser.add_argument("--proxy-security-group", help="Security group for the proxy VM (name or ID)")
    parser.add_argument("--output-dir", default=".", help="Where to write the JSON and HTML reports")
    args = parser.parse_args(argv)
    kinds = [kind for kind, _ in args.endpoint_override or []]
    repeated = sorted({kind for kind in kinds if kinds.count(kind) > 1})
    if repeated:  # RSC also rejects more than one override per service
        parser.error("--endpoint-override is given more than once for: " + ", ".join(repeated))
    prompt_for_missing(args, baseline)
    return args


def ask_password(username: str) -> str:
    while True:
        password = getpass.getpass("Password for %s (hidden): " % username)
        if password:
            return password
        print("  The password is required.")


def write_private(path: str, text: str) -> None:
    # The reports name the host, the user and the endpoints, so only the owner may read them.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def load_baseline(path: str = BASELINE_FILE) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # never crash on characters the console cannot show (e.g. Windows cp1252)
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    baseline_doc = load_baseline()
    args = parse_args(argv, baseline_doc)
    password = ask_password(args.username)
    print("\nChecking %s ...\n" % args.auth_url)
    redactor = Redactor()
    redactor.add(password)
    baseline = baseline_doc["cdm_versions"][args.baseline_row]
    transport = Transport(args.cacert, int(baseline["request_timeout_seconds"]))
    report = Checker(args, password, baseline, transport, redactor, verbose=True).run()
    print()
    meta = {
        "Generated (UTC)": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "Script version": SCRIPT_VERSION,
        "Baseline version": baseline_doc["baseline_version"],
        "Rubrik CDM version": "%s (requirements for %s and later)" % (args.cdm_version or "not given, latest assumed",
                                                                      args.baseline_row),
        "Keystone URL": args.auth_url,
        "Region / interface": "%s / %s" % (args.region, args.interface),
        "Run from": socket.gethostname() + " (network checks are only valid from the Rubrik cluster's network)",
    }
    # Findings are scrubbed in Report.add. Scrubbing the whole JSON text could rewrite keys such as "Pass".
    meta = {key: redactor.scrub(value) for key, value in meta.items()}
    data = build_report_json(report, meta)
    text = json.dumps(data, indent=2)
    os.makedirs(args.output_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(args.output_dir, "openstack-readiness-%s.json" % stamp)
    html_path = os.path.join(args.output_dir, "openstack-readiness-%s.html" % stamp)
    write_private(json_path, text)
    write_private(html_path, render_html(data))
    print_console(data)
    print("Reports: %s, %s" % (json_path, html_path))
    return 0 if report.verdict() == "Ready" else 1


if __name__ == "__main__":
    sys.exit(main())
