# Decisions

High-level decisions about architecture, design, behaviour and style, with the reasoning behind
them. Update this file when a decision changes; the reasoning matters more than the decision.

## Purpose and principles

**The tool observes, it never acts.** It decodes, displays and flags, but never opens links,
resolves host names, reads referenced files or executes anything. Even a DNS lookup can tell an
attacker that a code was scanned.

**All input is hostile.** That includes the image file, the decoded text and every field inside
binary formats. Every size, length and count read from input is bounds-checked, and every
expensive operation has a hard limit.

**Priorities:** security, robustness and readability come first; efficiency matters, but never at
their expense.

**Findings are heuristics.** A finding means "a careless consumer could be harmed", not "this is an
attack", and a clean result is never presented as proof of safety.

## Architecture

```
cli ──> decode ──> model
 │                   ^
 └────> analysis ────┤
            │        │
            └──> ticket
text  (used by all for safe output)
```

| Package | Responsibility |
|---|---|
| `model` | `Payload`, `Finding`, `Severity`. No dependencies, no barcode library types. |
| `decode` | Image file to `Payload`s. The only package that depends on ZXing. |
| `analysis` | `PayloadAnalyzer` picks the payload kind and runs focused `TextCheck`s. |
| `ticket` | Railway ticket format (UIC 918.3) and bounded decompression. |
| `text` | Terminal-safe escaping and ASCII-only case handling. |
| `cli` | Argument handling, report printing and exit codes. |

- **One check per concern.** Each `TextCheck` covers one kind of threat (control characters,
  Unicode spoofing, schemes, URLs, injection, privacy). Checks are stateless and independent, so
  they can be read, tested and extended in isolation.
- **The model is library-free.** `Payload.format` is a string rather than a ZXing enum, so the
  analysis never depends on the decoding library and the library could be replaced.
- **Payloads keep both text and bytes.** The text is what a scanner app acts on; the bytes are
  needed for binary formats, where re-encoding text would lose information.

## Functional decisions

- **Supported symbologies:** QR and Aztec only. They cover links, tickets and most phone use;
  fewer decoders means less attack surface.
- **Payload kinds:** a railway ticket (detected by its `#UT` prefix), other binary data (over 10 %
  control characters, at least 32 characters long), or text. Short strings are never treated as
  binary, otherwise a few control characters could make text skip the text checks.
- **Scheme vs. URL checks:** the scheme check looks only at the start of the payload, because that
  is what scanner apps act on. URL checks run on every link found anywhere in the text.
- **Ticket free-text fields** go through the same content checks as text payloads; a passenger
  name can carry an injection as well as a URL can.
- **Ticket signatures are not verified,** since that needs each operator's public key. The report
  says so explicitly.
- **Severity scale:** `INFO` (neutral), `LOW` (unusual), `MEDIUM` (look closer), `HIGH` (likely
  crafted to harm). Findings are sorted most severe first.
- **Exit codes:** `0` no high-risk findings, `1` usage error or unreadable input, `2` at least one
  high-risk finding. High risk wins over errors so scripts never miss it.

## Security measures

| Threat | Measure |
|---|---|
| Image decompression bomb | File size (20 MB) and pixel count (40 M) checked from the header before decoding. |
| Exotic image codecs | ZXing's optional codec and command-line dependencies are excluded, and the build fails if they return; only the JDK's image readers are used. |
| zlib decompression bomb | Output capped at 64 KiB; high compression ratios are flagged. |
| Malicious length fields | Every length is validated against the data actually available. |
| Terminal injection | All payload text reaches output only through `SafeText`. |
| Regular-expression DoS | Patterns use bounded repetition only; analysed text is capped at 16,384 characters. |
| Unicode case-mapping tricks | Keywords are compared after ASCII-only lower-casing. |
| Leaking content into logs | `Payload.toString()` omits the content. |
| Hidden characters in the code base | Java sources must be ASCII-only, enforced by a test; other characters are written as escapes. |

## Packaging

- **Distributed as a Docker image** on GitHub Container Registry, so users need nothing but Docker.
  Images are built for amd64 and arm64 when a release is published, with provenance and an SBOM
  attached.
- **The image holds as little as possible:** a Java runtime trimmed with jlink to the two modules
  the tool needs, the application and its dependencies, on a distroless base without shell or
  package manager. It runs as a non-root user.
- **Isolation comes from how the container is run.** The documented command removes network
  access, capabilities and write access, limits memory and processes, and mounts only the current
  folder, read-only. CI runs the image with exactly these restrictions.
- **Base images are pinned by digest** and kept current by Dependabot. The build stage runs the
  Maven wrapper, so the image always uses the same verified Maven version as everyone else. It
  installs `unzip` first, because without it the wrapper silently switches to a differently
  packaged download and its checksum check fails.
- **The jar keeps its dependencies separate** in `lib/`, referenced from the manifest, so their
  licences stay intact and `java -jar` works without a fat jar.

## Code style and quality

- **Java 25**, the latest LTS release. End users run the Docker image and do not need Java.
- **Formatting:** google-java-format via Spotless; the build fails on unformatted code.
- **Static analysis:** Error Prone at compile time, with all warnings treated as errors;
  SpotBugs with FindSecBugs on the compiled classes.
- **Coverage:** JaCoCo requires 80 % line and 75 % branch coverage overall, and 90 % line
  coverage for `analysis` and `ticket`, which parse untrusted input.
- **Immutability:** value types are immutable; byte arrays are copied on the way in and out
  (records are avoided for types holding arrays, since records expose them directly).
- **Javadoc** explains what and why, not how. It is kept sparse but covers anything a reader with
  some Java experience would otherwise have to guess.
- **Dependencies:** as few as possible, with every version pinned, including Maven plugins and the
  Maven version used by the wrapper (verified by checksum).
- **Tests** use generated data only. Real tickets or personal data never enter the repository.
- **Fuzz tests** feed random and damaged data to the image decoder, the ticket parser, the text
  checks and the report. They are plain JUnit tests with fixed seeds, so they need no extra
  dependency and give the same result on every build. `-Dfuzz.iterations=<n>` runs a longer search;
  a bug found that way gets its own regression test.

## Workflow

- Work happens on `main` until version 1.0.
- Commits follow Conventional Commits with a mandatory scope, `type(scope): subject`, and are kept
  small enough that the title summarises the change.
- Every commit builds and passes all quality gates on its own, and functionality that can
  reasonably be tested is committed together with its tests.
- Commit messages are checked by commitlint in CI (`commitlint.config.mjs`), including the
  project's own rules: required scope, 50-character header, bulleted body wrapped at 72.
- Releases are automated with release-please: it keeps a release pull request with the next
  version (from the commit types) and a generated `CHANGELOG.md`. Merging it tags and publishes
  the release, so releasing stays a deliberate step. That pull request is the only exception to
  working directly on `main`. Before 1.0.0, breaking changes bump the minor version.
- CI runs the full build and a smoke test of the hardened container on every push. Dependabot
  proposes dependency, base image and action updates, with commit messages in the same format.
- GitHub Actions are pinned to commit SHAs. Workflow tokens are read-only, except in the release
  workflow: one job creates pull requests, tags and releases, and one publishes the image.

## Known limitations

- Detection is heuristic and will miss novel tricks.
- UIC ticket signatures are not verified.
- The newer ticket format DOSIPAS (ASN.1) is not parsed.
- Workflows on release-please's pull requests wait for manual approval, since the pull requests
  are opened by a bot. The release pull request only changes the version and changelog; the code
  it releases has already passed CI on `main`.
- ZXing 3.5 cannot read back some QR codes it generates itself (for example the text
  `javascript:alert(1)`), so tests avoid such inputs.
