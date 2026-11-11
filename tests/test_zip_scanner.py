import io
import zipfile

import pytest

from app.services.zip_scanner import scan_zip_bytes


def create_test_zip(files):
    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w") as archive:
        for filename, content in files.items():
            archive.writestr(filename, content)

    return buffer.getvalue()


def test_scan_zip_with_secret():
    zip_data = create_test_zip({
        "config.py": 'aws_key = "AKIA1234567890ABCDEF"',
        "hello.py": "print('Hello World')"
    })

    result = scan_zip_bytes(zip_data)

    assert result["scanned_files"] == 2
    assert result["total_findings"] == 1
    assert result["findings"][0]["type"] == "AWS Access Key"


def test_scan_zip_without_secrets():
    zip_data = create_test_zip({
        "hello.py": "print('Hello SecretSweep')"
    })

    result = scan_zip_bytes(zip_data)

    assert result["total_findings"] == 0


def test_invalid_zip():
    with pytest.raises(ValueError, match="Invalid ZIP file"):
        scan_zip_bytes(b"This is not a ZIP file")


def test_unsupported_file_is_skipped():
    zip_data = create_test_zip({
        "image.png": "sample image content"
    })

    result = scan_zip_bytes(zip_data)

    assert result["scanned_files"] == 0
    assert result["total_findings"] == 0