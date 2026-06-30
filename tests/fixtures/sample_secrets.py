"""
Test fixture — intentionally contains fake credentials for scanner testing.
These are NOT real credentials. All values are fabricated for unit tests only.
"""

# Fake AWS key — matches SIC-AWS-KEY pattern
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

# Fake GitHub token — matches SIC-GHP-TOKEN pattern
FAKE_GH_TOKEN = "ghp_" + "A" * 36

# Fake hardcoded password — matches SIC-HARDCODED-PW pattern
DB_PASSWORD = "supersecret123"

# Fake JWT
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
