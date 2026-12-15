# Barcode Bouncer

Decodes QR and Aztec codes and inspects their content **without acting on it**. Nothing is
opened, followed, resolved or executed. The content is shown escaped, and anything suspicious is
flagged with a severity and an explanation.

It is a learning project about input validation and the attack surface of barcode scanners:
what a malicious code could do to a careless scanner app, and how to read one safely.

## Usage

The only requirement is [Docker](https://docs.docker.com/get-docker/). Run the tool from the
folder that holds your images:

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 512m --pids-limit 64 \
  -v "$PWD:/work:ro" ghcr.io/juninatt/barcode-bouncer ticket.png
```

The options lock the container down: no network access, a read-only file system, no Linux
capabilities and limited memory and processes. The current folder is mounted read-only, and
nothing outside it is visible. The image has no shell and runs as a non-root user.

To inspect text instead of an image, replace `ticket.png` with `--text "https://..."`.
On Windows PowerShell, use `${PWD}` instead of `$PWD` and a backtick instead of `\` for line
breaks.

Example output:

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

Exit codes: `0` no high-risk findings, `1` usage error or unreadable input, `2` at least one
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

Requires Java 25. Maven does not need to be installed; the included wrapper (`mvnw`) downloads
a pinned version and verifies its checksum.

```sh
./mvnw verify                      # build, tests, formatting, static analysis, coverage
./mvnw spotless:apply              # format the code
./mvnw package -DskipTests         # build target/barcode-bouncer-<version>.jar and target/lib/
java -jar target/barcode-bouncer-<version>.jar ticket.png
docker build -t barcode-bouncer .  # build the image locally
```

CI runs the full build and a smoke test of the hardened container on every push. Test data is always generated; real tickets or other
personal data never belong in the repository.

## License

[MIT](LICENSE)
