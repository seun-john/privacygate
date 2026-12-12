<p align="center">
  <img src="assets/logo.png" alt="PrivacyGate logo" width="420">
</p>

# PrivacyGate

Redact sensitive values from text before you paste it into an AI service.

PrivacyGate replaces emails, phone numbers (including Nigerian formats), card numbers, BVN and NIN, bank account numbers, API keys, passwords, JWTs and private keys with stable placeholders such as `[EMAIL_001]`. It runs on your machine, uses only the Python standard library, and never makes a network request.

```text
$ privacygate redact notes.txt -r notes.clean.txt -t "Project Falcon"
```

```text
before: Ring 0803 123 4567 or ada@example.com about Project Falcon.
after:  Ring [PHONE_001] or [EMAIL_001] about [CONFIDENTIAL_001].
```

## Install

Requires Python 3.10 or newer.

```bash
pip install git+https://github.com/seun-john/privacygate.git
```

## Use

| Command | What it does |
| --- | --- |
| `privacygate redact FILE -r OUT [-t TERM ...] [--terms-file F] [--term-substrings] [--mapping-out M]` | Redact a UTF-8 text file and write the cleaned copy to `OUT`. |
| `privacygate restore FILE -m MAP -r OUT` | Put the originals back using a mapping saved by `--mapping-out`. Placeholders an AI reply changed to `[email_001]`, `EMAIL_001` or `[EMAIL_1]` are still restored; placeholders the mapping does not know are left in place and reported as `PLACEHOLDERS_LEFT` (exit 1 with `--strict`), with `left_in_text` and `unused_mapping_entries`. |
| `privacygate scan input.json` | Redact the `text` field of a JSON file (`{"text": "...", "confidential_terms": [...]}`) and print the report. |

Every command also takes `-o report.json`, `--html report.html` and `--strict`. With `--strict`, the exit code is 1 when anything was redacted, which suits a CI step that blocks text containing secrets. Exit codes: 0 completed, 1 strict findings, 2 unusable input, 3 `--min-coverage` was not met.

**Output paths are checked.** `-r`, `--mapping-out`, `--restored-out`, `-o` and `--html` must all be different files, and none may be the input file, the mapping, a terms file or an allow file (symlinks are followed). Otherwise the command exits 2 and writes nothing, so the mapping can never land in the "redacted" file and no output can replace your original. The mapping file is created readable by you only, and you get a warning when it sits in the same folder as the redacted file.

**Coverage.** `scan` and `redact` add a `coverage` object and print a line on stderr, for example `coverage: decided 4 of 4 values`. The decided items are the distinct values the patterns found and redacted; the undecided items (`number_left_in_text`) are distinct runs of 7 or more digits still in the output, which is where a missed ID, account or phone number would be (they are counted, never shown). `suppressed` counts the matches an allow list left in the text. Names, addresses and other free text are not looked for unless listed as confidential terms, and the `notes` say so every time. `--min-coverage PCT` exits 3 when fewer than PCT percent of items were decided; a text with nothing found and no digit runs left passes.

The same value always gets the same placeholder within one run, so a model can still tell that two mentions are the same person or number. Emails and confidential terms are compared without case (`ADA@EXAMPLE.COM` and `ada@example.com` share one placeholder) and numbers by their digits (`0803 123 4567`, `+234 803 123 4567` and `08031234567` share one); the mapping keeps the first spelling. The report counts what was redacted by kind and never repeats the original values.

## Shared mailboxes and helplines

Role mailboxes (`support@`, `hr@`) and published helplines name a function, not a person, but they look like personal data, so they are redacted by default. To keep them in the text:

| Option | Effect |
| --- | --- |
| `--allow-role-addresses` | Leave addresses whose local part is a common role name (`info`, `support`, `help`, `billing`, `hr`, `noreply`, and similar; see `ROLE_LOCAL_PARTS` in `redact.py`). A `+tag` suffix is ignored. |
| `--allow GLOB` | Leave any email or phone number matching a case-insensitive glob, for example `recon@example.org`, `*@example.org` or `+234 1 555 *`. Repeatable. |
| `--allow-file F` | The same globs, one per line. |

In `scan` input the same settings are `"allow_role_addresses": true` and `"allow": [...]`. Allowed values stay in the output text; the report states how many were kept per kind (`allowed_kept`) and never lists them. Only `EMAIL` and `PHONE` can be allowed: passwords, tokens, keys, national IDs, bank accounts and card numbers are always redacted, and a confidential term always wins over an allow rule. A personal address at the same domain as an allowed role address is still redacted.

## What it detects

| Kind | Rule |
| --- | --- |
| `EMAIL` | Standard address syntax. |
| `PHONE` | International numbers starting with `+` with a real country code, and Nigerian numbers written as `0803 123 4567`, `08031234567`, `2348031234567`, `+234 (0) 803 123 4567`, `234-803-123-4567`, `080 3123 4567`, `0803 1234 567`, `(0803) 123 4567`, `0803.123.4567`, and landlines with a separator after the area code (`01-2700000`, `02 231 0000`). Figures such as `+12 345 678 90` or `+0.25` are not phones. |
| `NATIONAL_ID` | An 11-digit number, with or without spaces, dots or dashes (`2212-345-6789`), next to `BVN`, `NIN`, `vNIN`, `N.I.N`, `Bank Verification Number`, `National ID` or `National Identification Number`. |
| `BANK_ACCOUNT` | A 10-digit NUBAN, with or without separators, next to `account`, `acct`, `acc no`, `a/c`, or a Nigerian bank or wallet name (`GTBank 0123456789`, `0123456789 Zenith Bank`, Access, UBA, First Bank, Opay, Moniepoint, Palmpay, Kuda and others). |
| `CARD` | 13 to 19 digits that pass the Luhn check. Random long numbers are left alone. |
| `PASSWORD` | The value after `password`, `passwd`, `pwd`, `passphrase` (to the end of the line or the next `, ` so `P@ss w0rd!` is taken whole), `password is ...`, and the value after `api key`, `secret`, `client secret`, `access token` and similar. |
| `PIN` | The digits after `PIN`, `OTP`, `passcode`, `CVV` or `CVC`. |
| `PASSPORT`, `DATE_OF_BIRTH`, `REG_NUMBER` | A passport number, date of birth, or matric, registration, hospital, folder, patient, staff or student number after its label. |
| `TOKEN`, `JWT`, `PRIVATE_KEY` | Common API key formats (including Paystack and Stripe-style `sk_live_`/`pk_test_` and Flutterwave `FLWSECK-` keys), JSON web tokens, and PEM private keys (including encrypted and PGP private key blocks). |
| `CONFIDENTIAL` | Any term you pass with `-t` or `--terms-file`, matched case-insensitively as a whole word, so `Ade` does not match inside `Adeyemi`. Add `--term-substrings` to match inside longer words too. |

## Limits

- **Pattern matching is incomplete.** Names, addresses, organisations and free-text identifiers are only caught when you list them as terms. Read the cleaned text before sharing it.
- Names and street addresses are not detected. Unlabelled numbers are not redacted either, but the coverage block counts the digit runs left in the text so you know to check them.
- An unlabelled 11-digit number is not treated as a BVN, because that would redact order numbers and timestamps. Label it or list it as a term.
- The mapping file written by `--mapping-out` contains the original confidential values in plain text. It is only created when you ask for it, and only you can read it on macOS and Linux. Keep it away from the redacted file, somewhere safe, or delete it. PrivacyGate does not encrypt it.
- Text that already contains a generated placeholder such as `[EMAIL_001]` is refused, because restoring it would be ambiguous.
- Files over 10 MiB are refused.

## Develop

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest -q
```

MIT licence.


## Research paper

This tool was evaluated, with and without each tool, in an open preprint: Oluwawalemi, O. J. (2026). Do Verification Tools Improve on an AI Reader? A With-and-Without Evaluation of Fifteen Open-Source Tools for AI-Assisted Research. Zenodo. https://doi.org/10.5281/zenodo.23404947

The test corpora, truth labels, verdicts and scripts are in the same Zenodo record. Independent replication and testing are welcome. Please open an issue to share results.
