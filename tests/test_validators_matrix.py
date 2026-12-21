"""Parametrized binary magic header and size boundary tests."""

import io
import pytest
from werkzeug.datastructures import FileStorage
from utils.validators import validate_uploaded_file


@pytest.mark.parametrize(
    "payload",
    [b"%PDF-1.7", b"PK\x03\x04zip", b"\x7fELF", b"MZ\x90", b"\x89PNG\r\n", b"\x00nullbyte"],
)
def test_rejects_binary_payloads_disguised_as_csv(payload):
    fs = FileStorage(stream=io.BytesIO(payload), filename="spoof.csv")
    ok, _msg, _ext = validate_uploaded_file(fs, {"csv", "txt"}, 1024 * 1024)
    assert ok is False


def test_rejects_oversized_and_no_ext():
    big = FileStorage(stream=io.BytesIO(b"a,b\n" * 400), filename="big.csv")
    assert validate_uploaded_file(big, {"csv", "txt"}, 50)[0] is False
    no_ext = FileStorage(stream=io.BytesIO(b"hello"), filename="README")
    assert validate_uploaded_file(no_ext, {"csv", "txt"}, 1024)[0] is False
