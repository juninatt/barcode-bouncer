# Barcode Bouncer

Decodes QR and Aztec codes and inspects their content **without acting on it**. Nothing is
opened, followed, resolved or executed. The content is shown escaped, and anything suspicious is
flagged with a severity and an explanation.

It is a learning project about input validation and the attack surface of barcode scanners:
what a malicious code could do to a careless scanner app, and how to read one safely.

## Requirements

- Java 25

Maven does not need to be installed; the included wrapper (`mvnw`) downloads a pinned version and
verifies its checksum.

## Usage

```sh
./mvnw -q compile exec:java -Dexec.args="ticket.png"
./mvnw -q compile exec:java -Dexec.args="--text https://bank.example@10.0.0.1/"
```

On Windows, use `mvnw.cmd` and quote the whole `-Dexec.args=...` argument. A self-contained
package that needs no setup is planned. Example output:

```text
[1] text from command line, 30 bytes, 30 characters
Content (escaped):
  https://bank.example@10.0.0.1/
Findings:
  [HIGH  ] url.userinfo             URL contains '@' before the host: ...
  [HIGH  ] url.internal             Points to a local or internal address (10.0.0.1): ...
  [INFO  ] scheme.https             https link (not opened).
Verdict: HIGH RISK - do not act on this content.
```

Exit codes of the application: `0` no high-risk findings, `1` usage error or unreadable input, `2` at least one
high-risk finding.

## What is checked

| Area | Examples |
|---|---|
| The image itself | File size and pixel dimensions are limited *before* decoding. |
| Display | Terminal escape sequences, control characters, bidi overrides and invisible characters are escaped. |
| Actions | `javascript:`, `data:`, `file:`/UNC paths, app intents, premium-rate `tel:`/`sms:`, Wi-Fi configs, deep links. |
| Links | `user@host` tricks, internal and obfuscated IP addresses, punycode, link shorteners, plain http. |
| Injection | SQL, HTML/XSS, Log4Shell, XXE, shell commands, path traversal, templates, format strings, CRLF. |
| Unicode | Homoglyphs (Latin mixed with Cyrillic or Greek), "Trojan Source" reordering. |
| Railway tickets | UIC 918.3 headers and records are parsed with bounds checks and capped decompression. |
| Privacy | Personal identity numbers, e-mail addresses and tokens stored in plain text. |

The checks are heuristics. A clean result does not prove that content is safe. See
[DECISIONS.md](DECISIONS.md) for the design and its known limitations.

## Development

```sh
./mvnw verify          # build, tests, formatting, static analysis, coverage
./mvnw spotless:apply  # format the code
```

All of these run in CI on every push. Test data is always generated; real tickets or other
personal data never belong in the repository.

## License

[MIT](LICENSE)
