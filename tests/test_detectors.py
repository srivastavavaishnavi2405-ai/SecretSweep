
from app.core.detectors import detect_secrets, mask_secret


def test_aws_key_detection():
    content = 'aws_key = "AKIA1234567890ABCDEF"'
    findings = detect_secrets(content)
    assert len(findings) == 1
    assert findings[0]["type"] == "AWS Access Key"
    assert findings[0]["severity"] == "CRITICAL"


def test_password_detection():
    content = 'password = "testpassword123"'
    findings = detect_secrets(content)
    assert len(findings) == 1
    assert findings[0]["type"] == "Hardcoded Password"


def test_secret_masking():
    result = mask_secret("1234567890abcdef")
    assert result == "1234********cdef"


def test_no_secret():
    content = "print('Hello SecretSweep')"
    findings = detect_secrets(content)
    assert len(findings) == 0


def test_github_token_detection():
    content = 'token = "ghp_abcdefghijklmnopqrstuvwxyz123456"'
    findings = detect_secrets(content)
    assert any(item["type"] == "GitHub Token" for item in findings)


def test_jwt_detection():
    content = "token = eyJabcdefghijk.abcdefghijk.abcdefghijk"
    findings = detect_secrets(content)
    assert any(item["type"] == "JWT Token" for item in findings)


def test_slack_token_detection():
    content = "token = xoxb-1234567890-abcdefghij"
    findings = detect_secrets(content)
    assert any(item["type"] == "Slack Token" for item in findings)


def test_placeholder_password_ignored():
    content = 'password = "your_password"'
    findings = detect_secrets(content)
    assert len(findings) == 0


def test_line_number_detection():
    content = "print('hello')\npassword = 'testpassword123'"
    findings = detect_secrets(content)
    assert findings[0]["line"] == 2

def test_normal_config_values_ignored():
    content = '''
database_host = "localhost"
port = 8000
debug = True
app_name = "SecretSweep"
'''
    findings = detect_secrets(content)
    assert len(findings) == 0


def test_placeholder_api_key_ignored():
    content = 'api_key = "your_api_key_here"'
    findings = detect_secrets(content)
    assert len(findings) == 0


def test_empty_password_ignored():
    content = 'password = ""'
    findings = detect_secrets(content)
    assert len(findings) == 0
