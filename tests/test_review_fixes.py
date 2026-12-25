"""Regression tests for the December 2026 review (one block per reported bug)."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from privacygate.cli import main
from privacygate.redact import redact, restore, restore_report


def note(tmp_path: Path, text: str = "Ring 0803 123 4567 or ada@example.com\n") -> Path:
    src = tmp_path / "a.txt"
    src.write_text(text, encoding="utf-8")
    return src


# Bug 1: --mapping-out may not overwrite the redacted output (or any other output).


def test_mapping_out_equal_to_redacted_out_is_refused(tmp_path: Path) -> None:
    src, out = note(tmp_path), tmp_path / "out.txt"
    code = main(["redact", str(src), "-r", str(out), "--mapping-out", str(out)])
    assert code == 2
    assert not out.exists() or "ada@example.com" not in out.read_text(encoding="utf-8")


def test_report_equal_to_redacted_out_is_refused(tmp_path: Path) -> None:
    src, out = note(tmp_path), tmp_path / "out.txt"
    assert main(["redact", str(src), "-r", str(out), "-o", str(out)]) == 2


def test_html_equal_to_mapping_out_is_refused(tmp_path: Path) -> None:
    src, out, m = note(tmp_path), tmp_path / "out.txt", tmp_path / "m.json"
    code = main(["redact", str(src), "-r", str(out), "--mapping-out", str(m), "--html", str(m)])
    assert code == 2


# Bug 2: no output may overwrite the input file.


@pytest.mark.parametrize("flag", ["--mapping-out", "-o", "--html"])
def test_no_output_overwrites_the_input(tmp_path: Path, flag: str) -> None:
    src = note(tmp_path)
    before = src.read_text(encoding="utf-8")
    assert main(["redact", str(src), "-r", str(tmp_path / "out.txt"), flag, str(src)]) == 2
    assert src.read_text(encoding="utf-8") == before


def test_input_reached_through_a_symlink_is_protected(tmp_path: Path) -> None:
    src = note(tmp_path)
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(src)
    except OSError:
        pytest.skip("symlinks not available")
    before = src.read_text(encoding="utf-8")
    assert main(["redact", str(src), "-r", str(link)]) == 2
    assert src.read_text(encoding="utf-8") == before


def test_restore_output_may_not_collide_with_report(tmp_path: Path) -> None:
    src, clean, m = note(tmp_path), tmp_path / "c.txt", tmp_path / "m.json"
    assert main(["redact", str(src), "-r", str(clean), "--mapping-out", str(m)]) == 0
    back = tmp_path / "back.txt"
    assert main(["restore", str(clean), "-m", str(m), "-r", str(back), "-o", str(back)]) == 2


def test_mapping_next_to_redacted_file_warns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src, out, m = note(tmp_path), tmp_path / "out.txt", tmp_path / "m.json"
    assert main(["redact", str(src), "-r", str(out), "--mapping-out", str(m)]) == 0
    captured = capsys.readouterr()
    assert "same folder" in captured.err
    assert "same folder" in json.loads(captured.out)["warning"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_mapping_file_is_private_to_the_owner(tmp_path: Path) -> None:
    src, out = note(tmp_path), tmp_path / "out.txt"
    m = tmp_path / "private" / "m.json"
    assert main(["redact", str(src), "-r", str(out), "--mapping-out", str(m)]) == 0
    assert stat.S_IMODE(os.stat(m).st_mode) == 0o600


# Bug 3: "+234 (0)" leaked the last four digits.


def test_plus_234_with_bracketed_zero_is_fully_redacted() -> None:
    assert redact("Call +234 (0) 803 123 4567")[0] == "Call [PHONE_001]"


# Bug 4: common Nigerian formats were missed.


@pytest.mark.parametrize(
    "text",
    [
        "Call 234-803-123-4567 today",
        "Call 080 3123 4567 today",
        "Call 0803 1234 567 today",
        "Call (0803) 123 4567 today",
        "Call 0803.123.4567 today",
        "Call 0803-123-4567 today",
        "Call +234-803-123-4567 today",
        "Call +234 80 3123 4567 today",
        "Call 0913 123 4567 today",
        "Landline 02 231 0000 today",
        "Landline 01-2700000 today",
    ],
)
def test_nigerian_phone_formats(text: str) -> None:
    clean = redact(text)[0]
    assert clean.endswith(" today") and "[PHONE_001]" in clean, clean
    assert not any(ch.isdigit() for ch in clean.replace("[PHONE_001]", "")), clean


@pytest.mark.parametrize(
    "text",
    [
        "BVN: 2212-345-6789",
        "BVN - 22123456789",
        "NIN number 1234 567 8901",
        "Bank Verification Number: 22123456789",
        "National Identification Number: 12345678901",
        "N.I.N 12345678901",
        "N.I.N. 12345678901",
        "vNIN 12345678901",
    ],
)
def test_bvn_and_nin_with_separators_and_long_labels(text: str) -> None:
    clean, mapping = redact(text)
    assert list(mapping) == ["[NATIONAL_ID_001]"], clean
    assert not any(ch.isdigit() for ch in clean.replace("[NATIONAL_ID_001]", "")), clean


@pytest.mark.parametrize(
    "text",
    [
        "Acc No: 0123456789",
        "Acct. No. 0123456789",
        "Account: 012-345-6789",
        "account number 0123 456 789",
        "GTBank 0123456789 (Oluwaseun Adeyemi)",
        "Access Bank, 0123456789",
        "Pay into 0123456789 Zenith Bank",
        "Moniepoint: 0123456789",
        "Opay 0123456789",
        "First Bank of Nigeria 0123456789",
    ],
)
def test_nuban_accounts_with_labels_or_bank_names(text: str) -> None:
    clean, mapping = redact(text)
    assert list(mapping) == ["[BANK_ACCOUNT_001]"], clean
    assert not any(ch.isdigit() for ch in clean.replace("[BANK_ACCOUNT_001]", "")), clean


@pytest.mark.parametrize(
    "text",
    [
        "ninety 12345678901 people",
        "order number 0123456789 shipped",
        "chapter 2 table 0123456789",
        "Accessed 2026, ref 0123456789",
    ],
)
def test_unlabelled_ten_and_eleven_digit_numbers_are_left_alone(text: str) -> None:
    assert redact(text)[0] == text


# Key-like fixtures are split so secret scanners do not mistake them for real keys.
@pytest.mark.parametrize(
    ("text", "kind", "leak"),
    [
        ("password is hunter2", "PASSWORD", "hunter2"),
        ("Password: P@ss w0rd!", "PASSWORD", "w0rd"),
        ("password = 'my pass word'", "PASSWORD", "pass word"),
        ("my PIN 4321 please", "PIN", "4321"),
        ("pin: 1234", "PIN", "1234"),
        ("OTP 123456", "PIN", "123456"),
        ("key sk" + "_live_abcdefghijklmnop1234", "TOKEN", "abcdefghijklmnop"),
        ("key pk" + "_test_abcdefghijklmnop1234", "TOKEN", "abcdefghijklmnop"),
        ("FLW" + "SECK_TEST-abcdef0123456789abcdef0123456789-X", "TOKEN", "abcdef0123"),
        ("FLW" + "SECK-abcdef0123456789abcdef0123456789-X", "TOKEN", "abcdef0123"),
    ],
)
def test_more_secret_forms(text: str, kind: str, leak: str) -> None:
    clean, mapping = redact(text)
    assert kind in {k[1:].rsplit("_", 1)[0] for k in mapping}, clean
    assert leak not in clean, clean


def test_password_value_stops_at_a_comma_before_the_next_field() -> None:
    assert redact("my password: hunter2, PIN 4321")[0] == (
        "my password: [PASSWORD_001], PIN [PIN_001]"
    )


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----",
    ],
)
def test_more_private_key_blocks(text: str) -> None:
    assert redact(text)[0] == "[PRIVATE_KEY_001]"


@pytest.mark.parametrize(
    ("text", "kind", "leak"),
    [
        ("Passport No: A12345678", "PASSPORT", "12345678"),
        ("DOB 12/03/1990", "DATE_OF_BIRTH", "1990"),
        ("Date of birth: 12-03-1990", "DATE_OF_BIRTH", "1990"),
        ("Matric No: 123456", "REG_NUMBER", "123456"),
        ("Reg no 2019/MPH/0123", "REG_NUMBER", "0123"),
        ("Hospital number: UCH/2024/5567", "REG_NUMBER", "5567"),
    ],
)
def test_labelled_research_identifiers(text: str, kind: str, leak: str) -> None:
    clean, mapping = redact(text)
    assert kind in {k[1:].rsplit("_", 1)[0] for k in mapping}, clean
    assert leak not in clean, clean


# Bug 5: confidential terms matched inside other words.


def test_terms_match_whole_words_only() -> None:
    clean, mapping = redact("Mrs Ade and Adeyemi went", ["Ade"])
    assert clean == "Mrs [CONFIDENTIAL_001] and Adeyemi went"
    assert mapping == {"[CONFIDENTIAL_001]": "Ade"}


def test_terms_can_opt_into_substring_matching() -> None:
    clean, _ = redact("Mrs Ade and Adeyemi went", ["Ade"], term_substrings=True)
    assert clean == "Mrs [CONFIDENTIAL_001] and [CONFIDENTIAL_001]yemi went"


def test_cli_term_substrings_flag(tmp_path: Path) -> None:
    src = note(tmp_path, "Ade and Adeyemi")
    out = tmp_path / "o.txt"
    assert main(["redact", str(src), "-r", str(out), "-t", "Ade"]) == 0
    assert out.read_text(encoding="utf-8") == "[CONFIDENTIAL_001] and Adeyemi"
    assert main(["redact", str(src), "-r", str(out), "-t", "Ade", "--term-substrings"]) == 0
    assert out.read_text(encoding="utf-8") == "[CONFIDENTIAL_001] and [CONFIDENTIAL_001]yemi"


def test_terms_with_punctuation_at_the_edges_still_match() -> None:
    assert redact("see (Falcon-2) now", ["(Falcon-2)"])[0] == "see [CONFIDENTIAL_001] now"


# Bug 6: restore silently left placeholders the AI had changed.


def test_restore_tolerates_case_brackets_and_padding() -> None:
    mapping = {"[EMAIL_001]": "ada@example.com"}
    text = "Reply to [email_001] or EMAIL_001 or [EMAIL_1] or [Email_001]."
    assert restore(text, mapping) == (
        "Reply to ada@example.com or ada@example.com or ada@example.com or ada@example.com."
    )


def test_restore_reports_leftovers_and_unused() -> None:
    mapping = {"[EMAIL_001]": "a@b.com", "[PHONE_001]": "0803"}
    text, leftovers, unused = restore_report("[EMAIL_001] and [EMAIL_002]", mapping)
    assert text == "a@b.com and [EMAIL_002]"
    assert leftovers == ["[EMAIL_002]"]
    assert unused == ["[PHONE_001]"]


def test_restore_does_not_touch_ordinary_words() -> None:
    assert restore("email_address and phone numbers", {"[EMAIL_001]": "x"}) == (
        "email_address and phone numbers"
    )


def test_cli_restore_flags_leftover_placeholders(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    red, m = tmp_path / "r.txt", tmp_path / "m.json"
    red.write_text("Write to [email_001] and [PHONE_009].", encoding="utf-8")
    m.write_text(json.dumps({"[EMAIL_001]": "a@b.com"}), encoding="utf-8")
    back = tmp_path / "back.txt"
    assert main(["restore", str(red), "-m", str(m), "-r", str(back), "--strict"]) == 1
    out = json.loads(capsys.readouterr().out)
    finding = out["findings"][0]
    assert finding["status"] == "PLACEHOLDERS_LEFT"
    assert finding["evidence"]["left_in_text"] == ["[PHONE_009]"]
    assert back.read_text(encoding="utf-8") == "Write to a@b.com and [PHONE_009]."


# Bug 7: same value, same placeholder, regardless of case or spacing.


def test_terms_and_emails_ignore_case_for_placeholders() -> None:
    clean, mapping = redact("Project Falcon and project falcon", ["Project Falcon"])
    assert clean == "[CONFIDENTIAL_001] and [CONFIDENTIAL_001]"
    assert mapping == {"[CONFIDENTIAL_001]": "Project Falcon"}
    clean, _ = redact("ADA@EXAMPLE.COM and ada@example.com")
    assert clean == "[EMAIL_001] and [EMAIL_001]"


def test_one_phone_written_two_ways_gets_one_placeholder() -> None:
    clean, _ = redact("0803 123 4567 or +234 803 123 4567 or 08031234567")
    assert clean == "[PHONE_001] or [PHONE_001] or [PHONE_001]"


# Bug 8: coverage counted only what was redacted, so it was always 100%.


def test_coverage_counts_number_runs_left_in_the_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "in.json"
    src.write_text(
        json.dumps({"text": "mail a@b.com, ref 0123456789 and 9988776655443"}), encoding="utf-8"
    )
    assert main(["scan", str(src), "--min-coverage", "50"]) == 3
    out = json.loads(capsys.readouterr().out)
    block = out["coverage"]
    assert (block["items"], block["decided"], block["undecided"]) == (3, 1, 2)
    assert block["reasons"] == {"number_left_in_text": 2}
    assert "0123456789" not in json.dumps(out["findings"])


def test_clean_text_passes_min_coverage(tmp_path: Path) -> None:
    src = tmp_path / "in.json"
    src.write_text(json.dumps({"text": "Nothing sensitive here."}), encoding="utf-8")
    assert main(["scan", str(src), "--min-coverage", "100"]) == 0


# Bug 9: the generic international pattern caught non-phones.


@pytest.mark.parametrize(
    "text",
    ["Score +12 345 678 90 on 2026", "change +0.25 (0.10-0.40) 95%", "CI: +1.2 (0.8 - 1.6) 2019"],
)
def test_signed_numbers_are_not_phones(text: str) -> None:
    assert redact(text)[0] == text


@pytest.mark.parametrize(
    "text", ["+44 20 7946 0958", "+1 (555) 010-9999", "+233 24 123 4567", "+27 21 123 4567"]
)
def test_real_international_numbers_still_redacted(text: str) -> None:
    assert redact(f"call {text} now")[0] == "call [PHONE_001] now"


# Security: patterns must stay fast on hostile input.


@pytest.mark.parametrize("chunk", ["a.", "a@", "0 ", "password: a ", "+1 "])
def test_patterns_are_linear_on_long_hostile_input(chunk: str) -> None:
    text = chunk * 50_000
    start = time.perf_counter()
    redact(text)
    assert time.perf_counter() - start < 3
