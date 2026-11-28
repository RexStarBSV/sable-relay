# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.** Disclosing a vulnerability publicly before a fix is available puts every operator at risk.

Instead, report it privately through GitHub's private vulnerability reporting:

1. Go to this repository's **Security** tab.
2. Click **Report a vulnerability** to open a private advisory.
3. Fill in the form. The report stays private to the maintainers until an advisory is published.

If private reporting is not yet enabled on the repository, open a minimal public issue that says only that you have a security report and are waiting for a private channel, with no details, and a maintainer will open one.

Please include as much as you can:

- A description of the vulnerability and its impact.
- The affected version, commit, or release.
- Steps to reproduce, a proof of concept, or the relevant code path.
- Any suggested fix or mitigation, if you have one.

## What to expect

- An acknowledgement of your report, normally within a few days.
- An assessment and, where the issue is confirmed, a coordinated fix and release.
- Credit for the discovery if you would like it, or anonymity if you prefer.
- Coordinated disclosure. Please give a reasonable window to ship a fix before any public write-up.

## Vulnerabilities also present upstream

Sable is a fork of [Relay Federation](https://github.com/indelible-federation/relay-federation) by Indelible Federation, and much of the code is upstream code.

**If the vulnerability you found is also present in the upstream project**, that is, it affects the original Relay Federation and not only Sable's own additions, **please also report it to the upstream maintainers**, through the upstream repository's security policy or contact, so it can be fixed there as well. Other operators run the upstream code, so responsible disclosure to both protects the whole ecosystem. Where a shared issue is reported here first, we will coordinate with upstream before any public disclosure.

For issues that are specific to Sable's own changes, for example the all-Tor path, the Tor-reachable provider layer, the trustless mesh-confirmation code, the binary transaction store, or the dashboard, report to the Sable contact above.

## Scope

In scope: the Sable bridge code, its mesh-protocol additions, its HTTP and API endpoints, and the dashboard.

Out of scope: vulnerabilities only in a third-party dependency (please report those to that dependency's own maintainers), and non-security bugs or feature requests (please use normal issues for those).

## Supported versions

Security fixes are provided for the current release. Please update to the latest release before reporting, and note the version or commit you tested.
