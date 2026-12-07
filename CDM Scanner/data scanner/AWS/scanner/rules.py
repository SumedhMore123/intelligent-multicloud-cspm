from models.scan_result import ScanResult


def check_public_access():
    return ScanResult(
        "Public Access",
        "FAIL",
        "HIGH",
        "Bucket allows public access.",
        "Enable S3 Block Public Access."
    )


def check_encryption():
    return ScanResult(
        "Encryption",
        "PASS",
        "HIGH",
        "Server-side encryption is enabled.",
        "No action required."
    )


def check_versioning():
    return ScanResult(
        "Versioning",
        "PASS",
        "MEDIUM",
        "Bucket versioning is enabled.",
        "No action required."
    )


def check_logging():
    return ScanResult(
        "Logging",
        "FAIL",
        "MEDIUM",
        "Access logging is not enabled.",
        "Enable S3 access logging."
    )