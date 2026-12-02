# Security policy

## Reporting a vulnerability

Please report security issues privately by e-mail to
**info@pajenicko.cz** - do not open a public issue or pull request for a
vulnerability.

Include what you can: the firmware version (Status page), the affected
part (web interface, REST API, webhook / e-mail, firmware update, ...),
steps to reproduce, and the impact you see. We will confirm the report,
keep you informed about the fix and credit you if you wish.

## Supported versions

Security fixes are made for the latest release (currently 1.0.x).

## Deployment notes

The gateway serves its admin interface and REST API over plain HTTP. Run
it in an isolated network or VLAN, or behind a TLS reverse proxy; keep API
tokens and the webhook secret in a secret store. "Signed images only"
(Firmware page) is off by default: switch it on unless you install your
own unsigned builds. The user guide
(`docs/html/index.html`, chapter "Security notes") has the details.
