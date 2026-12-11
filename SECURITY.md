# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem in VibeShield.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. If that option is not available, contact the maintainer, [@pranaybathini](https://github.com/pranaybathini), on GitHub and ask for a private channel, without including details of the issue.

Include what you can of:

- the affected version or commit,
- a description of the problem and its impact,
- steps or a minimal repository to reproduce it.

Examples of what counts: VibeShield executing code from the audited project, writing outside its output directory, leaking secrets into reports, or following instructions embedded in audited files.

A missed or false finding in an audited application is not a vulnerability in VibeShield. Please report those as regular issues, ideally with a fixture.

## What to expect

- Acknowledgement within 7 days.
- An initial assessment within 14 days.
- A fix or mitigation as soon as practical, coordinated with you.
- Credit in the release notes if you want it.

Please give us a reasonable chance to release a fix before any public disclosure. We will not disclose an unpatched issue publicly, and we ask the same of reporters.

## Using VibeShield responsibly

Only audit code you own or are authorised to test. Do not use VibeShield to find and publish vulnerabilities in other people's projects without their consent.
