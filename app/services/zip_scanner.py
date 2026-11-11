import io
import zipfile
from pathlib import PurePosixPath

from app.core.detectors import detect_secrets


MAX_UPLOAD_SIZE = 10 * 1024 * 1024
MAX_EXTRACTED_SIZE = 25 * 1024 * 1024
MAX_FILES = 1000
MAX_FILE_SIZE = 2 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".py", ".js", ".ts", ".java", ".cpp", ".c",
    ".cs", ".go", ".php", ".rb", ".env", ".yaml",
    ".yml", ".json", ".xml", ".txt", ".ini",
    ".cfg", ".properties", ".sh"
}

SKIP_DIRECTORIES = {
    "node_modules", ".git", ".venv", "venv",
    "__pycache__", "dist", "build"
}


def scan_zip_bytes(zip_data: bytes):

    if len(zip_data) > MAX_UPLOAD_SIZE:
        raise ValueError("ZIP upload exceeds 10 MB limit")

    findings = []
    scanned_files = 0
    total_extracted = 0

    try:
        with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:

            entries = archive.infolist()

            if len(entries) > MAX_FILES:
                raise ValueError("ZIP contains too many entries")

            for entry in entries:

                if entry.is_dir():
                    continue

                path = PurePosixPath(entry.filename)

                if path.is_absolute() or ".." in path.parts:
                    continue

                if any(part in SKIP_DIRECTORIES for part in path.parts):
                    continue

                if path.suffix.lower() not in ALLOWED_EXTENSIONS:
                    continue

                if entry.file_size > MAX_FILE_SIZE:
                    continue

                total_extracted += entry.file_size

                if total_extracted > MAX_EXTRACTED_SIZE:
                    raise ValueError("ZIP extracted size exceeds 25 MB limit")

                try:
                    with archive.open(entry) as file:
                        content = file.read(MAX_FILE_SIZE + 1)

                    if len(content) > MAX_FILE_SIZE:
                        continue

                    text_content = content.decode("utf-8", errors="replace")

                    file_findings = detect_secrets(text_content)

                    for finding in file_findings:
                        findings.append({
                            "file": entry.filename,
                            **finding
                        })

                    scanned_files += 1

                except (RuntimeError, OSError, zipfile.BadZipFile):
                    continue

    except zipfile.BadZipFile:
        raise ValueError("Invalid ZIP file")

    return {
        "scanned_files": scanned_files,
        "total_findings": len(findings),
        "findings": findings
    }