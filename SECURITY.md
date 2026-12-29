# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for a vulnerability.

Useful reports include:

- a way to make the scanner execute, import or evaluate content from a scanned folder;
- a way to make it read or follow paths outside the scanned folder, or open credential files;
- a malicious skill that gets a GREEN result while clearly doing harm (a detection bypass);
- a way to make `install` or `update` write something other than the scanned content, or write outside the destination;
- text from a scanned file that reaches a terminal or an AI agent unescaped.

Please use only harmless test patterns in reports (for example `example.invalid` domains), never working malware. Do not send us files from a real campaign; a link to a public report is enough.

We aim to confirm a report within 7 days. There is no fixed deadline for fixes: we fix confirmed problems as soon as we can and keep you informed. Reporters are credited unless they prefer otherwise.

## Supported versions

This is an early version (0.2). Only the newest version receives fixes.

## Verifying what you run

There is no signed release yet. Until there is, get the code only from this repository (see the quick start in the README) and note the commit you run.

Once signed releases exist, download them only from this repository's Releases page and check the SHA-256 checksum and the build attestation before you use one:

```bash
sha256sum -c SHA256SUMS
```

```bash
gh attestation verify skillgatehouse-<version>-skill.zip --repo 0mnin0/skillgatehouse
```

Copies published anywhere else are not maintained by us, even if they use the same name.
