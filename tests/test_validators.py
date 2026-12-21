"""Unit tests for uploaded file validation and custom regex safety."""

import io
from werkzeug.datastructures import FileStorage
from utils.validators import validate_custom_rule_input, validate_uploaded_file


def test_validate_uploaded_file_rejects_binary_magic():
    storage = FileStorage(stream=io.BytesIO(b"%PDF-1.4 fake"), filename="doc.csv")
    ok, msg, _ = validate_uploaded_file(storage, {"csv", "txt"}, 1024 * 1024)
    assert ok is False
    assert "Binary" in msg


def test_validate_custom_rule_input_checks_regex():
    assert validate_custom_rule_input("Bad", "[unclosed", "High")[0] is False
    assert validate_custom_rule_input("Emp Code", r"\bEMP-\d{4}\b", "Medium")[0] is True
