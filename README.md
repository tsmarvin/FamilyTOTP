# FamilyTOTP

A local TOTP enrollment helper for a family key store. The program generates secrets, stores them in `private/keys.json`, and renders one enrollment QR code PNG per member. Everything stays on this machine: the code makes no network connections.

The store starts with two members, Mom and Dad. Enroll more members with `add`; there is no fixed limit. Existing members keep their keys when you add someone.

## Install

Requires [Node.js](https://nodejs.org) 18 or newer. From the directory containing `package.json`, install the pinned dependency from `package-lock.json`:

```
npm ci
```

## Commands

Run every command from the directory that contains `family-totp.js`. All paths are relative to your current directory.

| Command | Effect |
|---|---|
| `node family-totp.js init` | Creates `private/keys.json` with two independently generated 160-bit secrets for Mom and Dad. Refuses to overwrite an existing file, so running it twice cannot destroy your keys. |
| `node family-totp.js add <name>` | Adds a new member with a fresh independent key. Existing keys are not changed. |
| `node family-totp.js qr <name>` | Renders `private/<name>.png`, the member's enrollment QR code. Replaces only that PNG; never touches other PNGs or `keys.json`. |
| `node family-totp.js rotate <name>` | Replaces only that member's key in `keys.json`. Run `qr <name>` afterward to render the new PNG. |

The QR code encodes an `otpauth://` URI with the issuer "Family Call", a 6-digit code, SHA-1, and a 30-second period — the defaults most authenticator apps expect.

### Member names

A member name must be 1 to 32 lowercase ASCII letters, digits, `_` or `-`, starting with a letter. Names that Windows reserves on every directory (`con`, `prn`, `aux`, `nul`, `com1` through `com9`, `lpt1` through `lpt9`) are rejected because `<name>.png` could not be created or addressed reliably there. Names with dots, spaces, uppercase letters, or path separators are rejected too. If a name is refused, the error states the rule instead of repeating the rejected value.

## Quick start

For a fresh install, run `init` once to create the store; afterward you do not run `init` again.

```
node family-totp.js init
node family-totp.js add alice
node family-totp.js qr alice
node family-totp.js rotate alice
node family-totp.js qr alice
```

If you already have `private/keys.json`, skip the `init` line and start at `add`: adding a member preserves each existing member's key, so your earlier enrollments keep working.

- `add alice` enrolls a new member named Alice with a fresh key and leaves Mom's and Dad's keys unchanged.
- `qr alice` renders `private/alice.png`. The command output does not print the member's name or the secret; it points you at the `private/` directory.
- `rotate alice` replaces only Alice's key; Mom's and Dad's keys and their PNGs stay as they were. Run `qr alice` afterward so the PNG matches the new key.

## Files and locations

| File | Contents |
|---|---|
| `private/keys.json` | Every member's secret: a JSON object mapping each member's name to one secret string. |
| `private/<name>.png` | That member's enrollment QR code. |
| `private/keys.lock` | Present only while `add` or `rotate` is updating `keys.json`. If a command says it is in the way and nothing else is running, the previous run was interrupted: delete it and run the command again. |

The program creates `private/` with owner-only permissions where the operating system supports it. Treat every file in `private/` as a secret and keep `keys.json` secret: anyone who reads `keys.json` or one of the PNGs can generate valid codes for that member. Do not commit these files, print them, or copy them to shared storage.

## Enroll

If you have not created the keys yet, run `node family-totp.js init` first, then `node family-totp.js qr mom` and `node family-totp.js qr dad`.

1. Scan `private/mom.png` with your own authenticator app and keep the entry. Scan `private/dad.png` too, so your phone holds both entries. Any app that reads `otpauth://` QR codes works (Google Authenticator, Aegis, 1Password, iCloud Keychain, and similar). Each entry shows a 6-digit code that changes every 30 seconds and carries the issuer name "Family Call"; the exact display format varies between apps.
2. Each member scans only their own PNG on their phone: Mom scans `private/mom.png`, Dad scans `private/dad.png`, and any added member scans their own `private/<name>.png`. Each member keeps only their own entry.
3. Compare paired codes after setup: for each member, your entry and their phone should show the same 6-digit code, counting down together. Matching codes confirm the enrollment.

Keep every entry on your phone. Your phone is the second holder of each secret, which is what lets you compare codes with each member.

## Rotating a key

```
node family-totp.js rotate <name>
node family-totp.js qr <name>
```

Then replace the old entry on both holders: the member deletes the old entry in their authenticator app and scans the new PNG, and you delete your old entry and scan the new PNG too.

After each rotation, compare paired codes again: your entry and the member's phone should show the same new 6-digit code.

The old secret stays valid on any device that still holds it, so re-enroll promptly after a rotation and treat the replaced secret as compromised if you have reason to doubt who saw it.

## Delivering QR codes safely

A PNG and the key it encodes are the same secret. Deliver each member's PNG in one of these ways:

- In person, displayed on this machine's screen.
- Through an end-to-end encrypted channel where you have verified the recipient, for example by checking the safety number or verified-device marker in your messaging app before sending.

Never send `keys.json`, a PNG, or a secret value by ordinary email, SMS, or cloud file sharing, and never decode a PNG with a third-party QR reader or website: the decoded secret leaves your machine.

A phone call is not a safe channel for reading out a secret: anyone on the line, or anyone with access to either handset, can record the value and enroll their own device. If a caller claims to be family and the request is unsolicited or high-stakes, hang up and call back at the trusted stored number. When you verify a caller over the phone, the caller provides the family code; you never provide a verifier or any secret value.

## Editing keys.json by hand

You can edit `private/keys.json` directly. It is a plain JSON object:

```json
{
  "mom": "<mom's secret: 32 canonical Base32 characters>",
  "dad": "<dad's secret: 32 canonical Base32 characters>",
  "alice": "<alice's secret: 32 canonical Base32 characters>"
}
```

Each value must be a secret generated by a cryptographically secure random source, not one made up by hand. Prefer `rotate` (see [Rotating a key](#rotating-a-key)) to create a new secret; it writes `private/keys.json` for you and prints the next step, the `qr` command. Never paste a secret taken from documentation, a tutorial, or any published example: sample values are publicly known and provide no protection.

Each value must be canonical Base32: uppercase letters A through Z and digits 2 through 7, exactly 32 characters, no `=` padding. Lowercase letters, spaces, hyphens, and trailing padding are tolerated and normalized on load; anything else is rejected with an error that never repeats the key value. Every member's key must be distinct: two members sharing a key is rejected. Entry names must follow the [member name rule](#member-names). Replace only the quoted value you intend to change; everything in this file is a secret.

## Maintenance

Dependabot keeps the npm and GitHub Actions dependencies current. Each ecosystem gets its own weekly scheduled group — `npm-dependencies` and `github-actions-dependencies` — that rolls every version update, including major versions, into one pull request per ecosystem, configured in `.github/dependabot.yml`. A stalled npm release then cannot hold up an Actions runner update, and each pull request can merge on its own schedule.

Security updates cannot join those groups: GitHub issues each one as its own pull request so it can reach you as fast as possible. To collect those into grouped pull requests as well, enable **Grouped security updates** in the repository's Dependabot settings if that suits your workflow.

When a "Tests" run succeeds on a pull request from Dependabot, a second workflow (`.github/workflows/dependabot-automerge.yml`) enables auto-merge with squash merging for both the npm and the GitHub Actions group pull requests. Tests runs against the merge result GitHub produces for the pull request, so the suite exercises the code as it would land. The auto-merge workflow uses only the built-in `GITHUB_TOKEN`, checks that the pull request author is Dependabot and that the pull request head associated with the successful run still matches the pull request's current head, and never bypasses branch protection.

### Repository settings this workflow expects

These settings are part of the intended setup. This document does not claim that they are already enabled on the live repository; check them under the repository's Settings:

- **Actions are enabled** for the repository.
- Branch protection on the default branch requires the `test` check (the job named `test` in `.github/workflows/tests.yml`) from GitHub Actions before merging.
- **Allow auto-merge** is on, so the workflow can schedule the merge.
- **Allow squash merging** is on, so the auto-merge can complete.
- No personal access token and no bypass grant: the workflow uses the built-in `GITHUB_TOKEN`, and branch protection stays in force for normal pull requests, which still wait for review and the required check.

If GitHub refuses the built-in `GITHUB_TOKEN` permission to merge an Actions update that edits a workflow file, a maintainer can enable auto-merge or merge that pull request in the GitHub UI once branch protection requirements are met. Its npm counterpart can proceed independently.

## Tests

Run the test suite from the directory containing `package.json`:

```
npm test
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The command succeeded. |
| 1 | A validation, usage, or file error. The message on standard error explains it and never contains a secret. |
