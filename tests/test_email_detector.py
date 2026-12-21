"""Unit tests for email address detection."""

from scanner.email_detector import detect_emails


def test_detects_standard_and_corporate_emails():
    text = "Reach ravi@gmail.com or finance.ops@acme-corp.co.uk for billing."
    hits = detect_emails(text)
    assert [h["value"] for h in hits] == [
        "ravi@gmail.com",
        "finance.ops@acme-corp.co.uk",
    ]
    assert hits[0]["rule_name"] == "Personal Webmail"
    assert hits[1]["rule_name"] == "Email Address"
    assert all(h["category"] == "email" for h in hits)


def test_ignores_image_asset_at_2x_filenames():
    text = "Asset banner@2x.png loaded next to icon@3x.webp"
    assert detect_emails(text) == []


def test_boosts_confidence_when_column_hint_is_email():
    hits = detect_emails("priya@gmail.com", column_hint="Customer Email")
    assert len(hits) == 1
    assert hits[0]["confidence"] >= 96


def test_plus_addressed_and_subdomain_emails():
    from scanner.email_detector import detect_emails
    hits = detect_emails("send to ops+alerts@mail.company.org for triage")
    assert [h["value"] for h in hits] == ["ops+alerts@mail.company.org"]


def test_ignores_invalid_at_mentions():
    from scanner.email_detector import detect_emails
    assert detect_emails("ping @channel without domain") == []
