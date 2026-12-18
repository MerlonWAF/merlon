# Security policy

Merlon is a web application firewall, so a way past it is a security problem for everyone who runs
it. Please report vulnerabilities privately, not in public issues, discussions or pull requests.

## How to report

- **GitHub:** [open a private security advisory](https://github.com/MerlonWAF/merlon/security/advisories/new)
  (preferred).
- **Email:** [security@merlonwaf.com](mailto:security@merlonwaf.com).

Include what you can: the Merlon version or commit, the relevant configuration (mode, profile,
paranoia level), the request or payload, what you expected and what happened. Use synthetic
data. Don't send real user traffic, credentials or personal data.

## What counts

In scope:

- **Bypasses:** a request that carries an attack past the shipped CRS rules, the model or the
  policy, where Merlon would be expected to catch it.
- Crashes, hangs or excessive resource use caused by crafted requests.
- Secrets or personal data that Merlon masks (passwords, tokens, API keys, cookies, card and bank
  numbers, emails, phone numbers) reaching decision events, logs, the model or the review UI.
- Ways to forge or reuse proof-of-work passes, or to downgrade a Tier 1 hard rule.
- Authentication, authorisation or CSRF problems in the review UI.
- Weaknesses in model or release signing and verification.

Out of scope:

- Volumetric denial of service. Merlon leaves this to the edge or CDN.
- Problems that need a deliberately weakened configuration, such as `monitor` mode not blocking.
- Findings in third-party components that aren't caused by how Merlon uses them; report those
  upstream (OWASP CRS, libmodsecurity, Pingora, ONNX Runtime).
- Automated scanner output without a demonstrated impact.

## What to expect

- We acknowledge your report within 3 business days.
- We send a first assessment within 10 business days.
- We aim to fix critical issues within 30 days, and keep you updated until the fix ships.
- We publish a GitHub security advisory with the fix and credit you by name if you want.

Please give us 90 days from your report before disclosing it publicly. We can agree a different
date together, for example if a fix ships sooner or needs longer.

## Supported versions

Merlon is before 1.0. Fixes go into the latest release and `main`; older releases are not patched.

## Safe harbour

We won't take legal action against research done in good faith under this policy: test only
against your own deployments, don't access or keep other people's data, and don't degrade
services you don't own. There is no bug bounty.
