# Changelog

## Unreleased

- Fixed: `--mapping-out`, `-o` and `--html` were not checked against the input or the redacted file, so the mapping (with every original value) could overwrite the "redacted" file, and any of them could overwrite the input. All output paths are now checked against every input and each other; a clash exits 2 and writes nothing.
- Fixed: `+234 (0) 803 123 4567` left the last four digits in the text.
- More Nigerian formats: grouped, dashed, dotted and bracketed mobiles, landlines, BVN/NIN with separators and long labels, NUBAN accounts next to `acc no` or a bank or wallet name, PINs/OTPs, Paystack/Flutterwave keys, encrypted and PGP private keys, passport numbers, dates of birth, and matric/registration/hospital numbers.
- Confidential terms match whole words by default (`--term-substrings` restores substring matching).
- The same email, term or number written in another case or layout gets the same placeholder.
- `restore` accepts placeholders an AI changed (case, brackets, padding) and reports unknown placeholders as `PLACEHOLDERS_LEFT` and unused mapping entries.
- Coverage now counts digit runs left in the text as undecided; a text with nothing in it passes `--min-coverage`.
- `+12 345 678 90` and similar figures are no longer taken for phone numbers.
- The mapping file is created with owner-only permissions, with a warning when it sits next to the redacted file. Patterns are bounded so hostile input cannot make them slow.

- `scan` and `redact` reports have a `coverage` block (values redacted, matches kept by an allow list, and a note on what the patterns cannot see), a one-line summary on stderr and in the HTML report.
- `--min-coverage PCT`: exit 3 when fewer than PCT percent of items were decided.
- Opt-in allow list for shared mailboxes and helplines: `--allow-role-addresses`, `--allow GLOB`, `--allow-file` (and `allow_role_addresses` / `allow` in `scan` input). Allowed values stay in the text and are counted in the report as `allowed_kept`. Only emails and phone numbers can be allowed. Default behaviour is unchanged.
- New `redact_allowing()` returns the kept counts; `redact()` is unchanged.

## 0.1.0

First release.

- Redaction of emails, international and Nigerian phone numbers, Luhn-valid card numbers, BVN/NIN and bank account numbers (when labelled), JWTs, API keys, passwords and private keys.
- Stable placeholders: the same value always gets the same placeholder within one run.
- Optional restore from an explicit mapping file.
