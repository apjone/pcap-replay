# Security Policy

## Supported versions

Only the **latest release** of pcap-replay receives security fixes. Older releases are not patched; please upgrade to the newest version before reporting an issue.

| Version | Supported |
| --- | --- |
| Latest release | ✅ |
| Any older release | ❌ |
| Unreleased `main` | Best effort |

## Reporting a vulnerability

**Please do not report security issues in public issues, pull requests or discussions.**

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](../../security/advisories/new)).

Please include:

- the version (`pcap-replay --version`) and operating system
- what the problem is and its impact
- steps or a minimal capture file that reproduces it. Strip any real traffic you would not want to share; synthetic captures are ideal
- any suggested fix, if you have one

## What to expect

- **Acknowledgement** within 7 days.
- **Assessment** and an initial response, including whether the report is accepted, within 14 days.
- **Fix** in a new release as soon as practical, prioritised by severity. Low-severity issues may be fixed in the next regular release.
- **Disclosure.** We coordinate disclosure with you and publish a GitHub security advisory once a fixed release is available. Reporters are credited unless they prefer otherwise.

This is a small, volunteer-maintained project, so these timelines are goals rather than guarantees.

## Scope

In scope:

- crashes, hangs or excessive resource use caused by a crafted pcap/pcapng file
- script injection or other unsafe content in the generated HTML player
- redaction options (`--redact-internal`, `--mask-public`, `--hide-host-ip`, `--redact`, `--public`) failing to hide what they promise
- vulnerabilities in the release binaries or build pipeline

Out of scope:

- information that is shown because no redaction option was used. Nothing is redacted by default, by design
- data that is still present in the capture file itself. The tool never modifies captures; do not share them
- vulnerabilities in ffmpeg, your browser or the operating system. Report those to their maintainers
- findings about the traffic in your own captures. The tool reports them, but they are not vulnerabilities in pcap-replay

## Safe harbour

We will not pursue or support legal action against anyone who researches and reports vulnerabilities in good faith under this policy, avoids privacy violations and service disruption, and gives us reasonable time to fix the issue before public disclosure.
