import pytest

from app.ingestion.redaction import Redactor, shannon_entropy

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
r = Redactor("test-salt")


@pytest.mark.parametrize(
    "text, kind, secret",
    [
        (f"AWS_ACCESS_KEY_ID={AWS_KEY}", "aws", AWS_KEY),
        ("token ghp_" + "a1B2" * 9 + " here", "github", "ghp_" + "a1B2" * 9),
        ("slack xoxb-1234567890-abcdefghij", "slack", "xoxb-1234567890-abcdefghij"),
        ("sk_live_" + "Ab12" * 6, "stripe", "sk_live_" + "Ab12" * 6),
        ("key sk-ant-api03-" + "Zx9_" * 8, "anthropic", "sk-ant-api03-" + "Zx9_" * 8),
        ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "jwt",
         "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"),
    ],
)
def test_token_formats_are_redacted(text, kind, secret):
    out, found = r.redact_text(text, "f")
    assert secret not in out
    assert f"[REDACTED:{kind}:{r.fingerprint(secret)[:8]}]" in out
    assert [f.type for f in found] == [kind]


def test_private_key_block_is_redacted_even_if_truncated():
    text = "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7\nmore"
    out, found = r.redact_text(text)
    assert "MIIEpAIBAAKCAQEA7" not in out
    assert found[0].type == "private_key"


def test_assignment_heuristic_redacts_only_the_value():
    out, found = r.redact_text("WEBHOOK_SIGNING_SECRET=whsec_test_51NzQEXAMPLEEXAMPLE")
    assert out.startswith("WEBHOOK_SIGNING_SECRET=[REDACTED:generic:")
    assert "whsec" not in out
    assert len(found) == 1


@pytest.mark.parametrize(
    "text",
    [
        "password=changeme",  # low entropy
        "AWS_ACCESS_KEY_ID=<set-in-vault>",  # placeholder
        "api_key=${API_KEY}",  # template variable
        "STRIPE_KEY=<your key>",
        "the token is valid",  # no assignment
    ],
)
def test_benign_values_are_left_alone(text):
    out, found = r.redact_text(text)
    assert out == text
    assert found == []


def test_same_secret_same_fingerprint_across_fields():
    a = r.redact({"content_excerpt": f"AWS_ACCESS_KEY_ID={AWS_KEY}"})
    b = r.redact({"body_excerpt": f'{{"content": "{AWS_KEY}"}}'})
    assert a.fingerprints == b.fingerprints


def test_fingerprint_depends_on_salt():
    assert Redactor("a").fingerprint(AWS_KEY) != Redactor("b").fingerprint(AWS_KEY)


def test_recursive_redaction_covers_nested_values_and_records_field_paths():
    result = r.redact({"details": {"files": [f"x {AWS_KEY}"]}, "n": 3})
    assert AWS_KEY not in str(result.value)
    assert result.value["n"] == 3
    assert result.redactions[0].field == "details.files[0]"


def test_already_redacted_text_is_stable():
    once, _ = r.redact_text(f"k={AWS_KEY}")
    twice, found = r.redact_text(once)
    assert twice == once and found == []


def test_empty_salt_is_rejected():
    with pytest.raises(ValueError):
        Redactor("")


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
