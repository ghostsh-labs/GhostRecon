"""Detect dangling CNAME records that point to unclaimed third-party services (subdomain takeover).

Pure DNS: the target host is never contacted. Every lookup goes through recon.Network's
DNS-over-HTTPS resolver, so exclusions are respected and no request reaches the investigation
target or the third-party service. A takeover candidate is reported as a lead for manual
verification, never as a confirmed takeover and never by attempting to claim the service.
"""

from .recon import json_response, observation
from .scope import domain, endpoint

# suffix -> (service label, signal).
#   "nxdomain":   an unclaimed target stops resolving, so a CNAME to this service that no longer
#                 resolves is a strong takeover candidate detectable by DNS alone.
#   "fingerprint": the service keeps resolving (wildcard DNS) even when the account is released, so
#                 only an HTTP body check -- which is out of scope for a DNS-only, same-scope recon
#                 pass -- can confirm it. GhostRecon flags these for manual review instead.
# Each suffix begins with a dot, so a plain substring test matches a subdomain of the service
# without matching a look-alike apex (".github.io" is not inside "notgithub.io"). Suffixes with
# at least three labels (e.g. ".proxy-ssl.webflow.com") also match the exact target hostname.
TAKEOVER_SERVICES = (
    (".herokuapp.com", "Heroku", "nxdomain"),
    (".herokudns.com", "Heroku", "nxdomain"),
    (".azurewebsites.net", "Azure App Service", "nxdomain"),
    (".cloudapp.net", "Azure Cloud Service", "nxdomain"),
    (".cloudapp.azure.com", "Azure", "nxdomain"),
    (".trafficmanager.net", "Azure Traffic Manager", "nxdomain"),
    (".blob.core.windows.net", "Azure Blob Storage", "nxdomain"),
    (".azureedge.net", "Azure CDN", "nxdomain"),
    (".elasticbeanstalk.com", "AWS Elastic Beanstalk", "nxdomain"),
    (".github.io", "GitHub Pages", "fingerprint"),
    (".s3.amazonaws.com", "AWS S3", "fingerprint"),
    (".s3-website", "AWS S3 website", "fingerprint"),
    # CloudFront is deliberately absent: almost every *.cloudfront.net CNAME is a live distribution,
    # and a released one cannot be re-registered under the same name, so it would only add noise.
    (".fastly.net", "Fastly", "fingerprint"),
    (".fastlylb.net", "Fastly", "fingerprint"),
    (".pantheonsite.io", "Pantheon", "fingerprint"),
    (".bitbucket.io", "Bitbucket", "fingerprint"),
    (".ghost.io", "Ghost", "fingerprint"),
    (".surge.sh", "Surge", "fingerprint"),
    (".readthedocs.io", "Read the Docs", "fingerprint"),
    (".wpengine.com", "WP Engine", "fingerprint"),
    (".zendesk.com", "Zendesk", "fingerprint"),
    (".helpscoutdocs.com", "Help Scout", "fingerprint"),
    (".statuspage.io", "Statuspage", "fingerprint"),
    (".uservoice.com", "UserVoice", "fingerprint"),
    (".netlify.app", "Netlify", "fingerprint"),
    (".netlify.com", "Netlify", "fingerprint"),
    (".myshopify.com", "Shopify", "fingerprint"),
    (".unbouncepages.com", "Unbounce", "fingerprint"),
    (".vercel-dns.com", "Vercel", "fingerprint"),
    (".vercel.app", "Vercel", "fingerprint"),
    (".onrender.com", "Render", "fingerprint"),
    (".fly.dev", "Fly.io", "fingerprint"),
    (".pages.dev", "Cloudflare Pages", "fingerprint"),
    (".gitlab.io", "GitLab Pages", "fingerprint"),
    (".amplifyapp.com", "AWS Amplify", "nxdomain"),
    (".azurestaticapps.net", "Azure Static Web Apps", "nxdomain"),
    (".azurecontainerapps.io", "Azure Container Apps", "nxdomain"),
    (".azurefd.net", "Azure Front Door", "nxdomain"),
    (".azure-api.net", "Azure API Management", "nxdomain"),
    (".proxy-ssl.webflow.com", "Webflow", "fingerprint"),
    (".sites.hubspot.net", "HubSpot", "fingerprint"),
    (".custom.intercom.help", "Intercom", "fingerprint"),
    (".freshdesk.com", "Freshdesk", "fingerprint"),
    (".hosting.gitbook.io", "GitBook", "fingerprint"),
    (".readme.io", "ReadMe", "fingerprint"),
    (".mintlify.dev", "Mintlify", "fingerprint"),
    (".cargocollective.com", "Cargo", "fingerprint"),
    (".kinsta.cloud", "Kinsta", "fingerprint"),
    (".domains.tumblr.com", "Tumblr", "fingerprint"),
    (".wordpress.com", "WordPress.com", "fingerprint"),
    (".strikinglydns.com", "Strikingly", "fingerprint"),
    (".launchrock.com", "LaunchRock", "fingerprint"),
    (".smartling.com", "Smartling", "fingerprint"),
)

CNAME = 5  # DNS record type
NXDOMAIN = 3  # DoH response status: the name does not exist
SEVERITY = {"dangling": "high", "review": "medium", "claimed": "info", "none": "info"}


def service_for(name):
    """(service label, signal) if ``name`` is a hostname under a takeover-prone service, else (None, None)."""
    if not isinstance(name, str):
        return None, None
    low = name.lower().rstrip(".")
    for suffix, service, signal in TAKEOVER_SERVICES:
        host = suffix.lstrip(".")
        if suffix in low or (host.count(".") >= 2 and low == host):
            return service, signal
    return None, None


def target_status(network, host):
    """"nxdomain", "resolves" or "no_address" for a service name, through the passive resolver.

    Only NXDOMAIN means the name is gone. A name that exists without an address (NODATA) is not
    proof of an unclaimed service, and a failed lookup raises instead of guessing, so the run fails
    and can be retried rather than being recorded as claimed or dangling.
    """
    for record in ("A", "AAAA"):
        exchange, answers = network.dns(host, record)
        if answers:
            return "resolves"
        if json_response(exchange).get("Status") == NXDOMAIN:
            return "nxdomain"
    return "no_address"


def assess(network, host):
    """Resolve a host's CNAME chain and judge whether it dangles to an unclaimed service.

    Returns an observation tuple. Pure DNS-over-HTTPS; the host and the third-party service are
    never contacted directly.
    """
    host = endpoint(host)
    exchange, _ = network.dns(host, "A")
    rows = json_response(exchange).get("Answer", [])
    aliases, service, signal, cname_target = [], None, None, None
    for row in rows:
        if row.get("type") != CNAME:
            continue
        try:
            alias = domain(str(row.get("data", "")))
        except ValueError:
            continue
        if alias not in aliases:
            aliases.append(alias)
        found_service, found_signal = service_for(alias)
        if found_service and service is None:
            service, signal, cname_target = found_service, found_signal, alias

    facts = {"host": host, "cname_chain": aliases[:10]}
    if service is None:
        facts.update({"classification": "none", "severity": "info"})
        return observation(host, exchange, facts)

    status = target_status(network, cname_target)
    if signal != "nxdomain":
        classification = "review"
    else:
        classification = {"nxdomain": "dangling", "resolves": "claimed"}.get(status, "review")
    facts.update({"cname_target": cname_target, "service": service, "target_status": status,
                  "classification": classification, "severity": SEVERITY[classification]})
    if classification == "dangling":
        facts["note"] = (f"{host} is a CNAME to {cname_target} ({service}), which returns NXDOMAIN; the "
                         "service name appears unclaimed and may be registrable (subdomain takeover). Verify "
                         "by hand before reporting -- GhostRecon never attempts to claim it.")
    elif classification == "review" and signal == "nxdomain":
        facts["note"] = (f"{host} is a CNAME to {cname_target} ({service}), which exists but has no address; "
                         "check by hand whether the service resource is still provisioned.")
    elif classification == "review":
        facts["note"] = (f"{host} is a CNAME to {cname_target} ({service}); confirm the service account is still "
                         "claimed. A released account here can allow a subdomain takeover, but only an HTTP check "
                         "of the service page can confirm it.")
    return observation(host, exchange, facts)


def reportable(facts):
    """Only a DNS-confirmed dangling pointer opens a finding; review cases stay leads."""
    return isinstance(facts, dict) and facts.get("classification") == "dangling"
