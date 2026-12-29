# Security

## Threat model

The verifier detects bundle edits, broken audit links, inconsistent manifest metadata, and invalid Ed25519 signatures. A valid self-consistent bundle does not prove who created it. Store the expected audit head or bundle hash through a separate trusted channel. Trust the public key only after checking its fingerprint independently.

## Runtime guarantees

The package has no runtime dependencies and makes no network requests. It reads only the bundle and public key paths supplied by the caller, plus the files inside the selected bundle directory. Bundle artifact names are fixed by the format; the verifier does not follow manifest-provided paths.

## Reporting

Report suspected vulnerabilities privately through GitHub private vulnerability reporting: https://github.com/aisquirrelcnc-spec/3in1term-verify/security/advisories. Do not open a public issue for a vulnerability. Include the affected version, reproduction steps, and impact. Do not include private keys or sensitive bundle contents.
