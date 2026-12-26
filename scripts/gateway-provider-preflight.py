#!/usr/bin/env python3
"""Read-only discovery check for an actual OAuth provider before enabling Kassentra.
Never reads client_secret_file or tokens. No redirects or environment proxies.
This checks metadata, NOT user login or actual token audience/claims/revocation.
"""
import argparse
import json
import ssl
import urllib.parse
import urllib.request
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--config", required=True, type=Path)
p.add_argument("--registration", choices=("predefined", "cimd", "dcr"), default="predefined")
args = p.parse_args()
cfg = json.loads(args.config.read_text())

def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)
    print("PASS: " + message)

def https_url(raw):
    if not isinstance(raw, str):
        return False
    try:
        u = urllib.parse.urlsplit(raw)
        return bool(u.scheme == "https" and u.hostname and not u.username and not u.password and not u.fragment and not u.query)
    except ValueError:
        return False

def origin(raw):
    u = urllib.parse.urlsplit(raw)
    return u.scheme, u.hostname, u.port or 443

issuer = cfg["issuer"]
require(https_url(issuer), "explicit HTTPS issuer")
require(https_url(cfg["resource"]), "explicit HTTPS resource identifier")
require(https_url(cfg["introspection_endpoint"]) and origin(cfg["introspection_endpoint"]) == origin(issuer),
        "introspection pinned to issuer origin")
require(bool(cfg.get("allowed_client_ids")), "explicit OAuth client allowlist")
require(bool(cfg.get("acl")), "explicit subject/device ACL")
ctx = ssl.create_default_context(cafile=str(Path(cfg["ca_file"])))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx), NoRedirect())
u = urllib.parse.urlsplit(issuer)
root = f"{u.scheme}://{u.netloc}"
path = u.path.rstrip("/")
candidates = [root + "/.well-known/oauth-authorization-server" + path, issuer.rstrip("/") + "/.well-known/openid-configuration"]
metadata = None
for url in candidates:
    try:
        with opener.open(urllib.request.Request(url, headers={"Accept":"application/json"}), timeout=5) as response:
            data = response.read(65537)
            if len(data) <= 65536:
                metadata = json.loads(data)
                break
    except (OSError, ValueError):
        continue
require(isinstance(metadata, dict), "pinned HTTPS discovery available (no redirects)")
require(metadata.get("issuer") == issuer, "discovered issuer exact match")
require(https_url(metadata.get("authorization_endpoint")) and https_url(metadata.get("token_endpoint")),
        "HTTPS authorization and token endpoints")
require("S256" in metadata.get("code_challenge_methods_supported", []), "PKCE S256 advertised")
require(metadata.get("introspection_endpoint") == cfg["introspection_endpoint"], "introspection endpoint exact match")
if args.registration == "cimd":
    require(metadata.get("client_id_metadata_document_supported") is True, "CIMD registration advertised")
elif args.registration == "dcr":
    require(https_url(metadata.get("registration_endpoint")), "DCR registration advertised")
else:
    print("INFO: predefined client; verify its redirect URI and PKCE in the provider configuration")
print("NEXT: real owner login/consent, dedicated resource token, audience/client/scope and revocation acceptance. Metadata alone is not production acceptance.")
