# Security Policy

Barcode Bouncer handles hostile input by design, so security reports are very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub instead:
**Security → Report a vulnerability** in this repository.

Useful details:

- what an attacker can achieve (crash, hang, memory exhaustion, misleading output, ...)
- a way to reproduce it, ideally the payload or a generated image
- the version or commit you tested

You can expect an initial reply within a week. Fixes are released as soon as practical, and
reporters are credited unless they prefer otherwise.

## Scope

In scope: anything where crafted input makes the tool crash, hang, use excessive resources, act
on the content, or print output that misleads the reader (for example unescaped control
characters).

Out of scope: a malicious code that is *not* flagged. Detection is heuristic; please open a
normal issue with the example so a check can be added.

## Supported versions

Only the latest release receives fixes.
