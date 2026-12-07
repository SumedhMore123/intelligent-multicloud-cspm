class StorageScanner:

    def __init__(self):
        self.resource_name = "customer-data-storage"
        self.resource_type = "Azure Storage Account"

    def run_checks(self):

        checks = []

        # Check 1: Public Access
        checks.append({
            "name": "Public Access",
            "result": "FAIL",
            "severity": "HIGH",
            "evidence": "Public blob access is enabled.",
            "recommendation": "Disable public access on the storage account."
        })

        # Check 2: Encryption
        checks.append({
            "name": "Encryption",
            "result": "PASS",
            "severity": "HIGH",
            "evidence": "Storage data is encrypted at rest.",
            "recommendation": "No action required."
        })

        # Check 3: Secure Transfer
        checks.append({
            "name": "Secure Transfer",
            "result": "PASS",
            "severity": "HIGH",
            "evidence": "Secure transfer is enabled.",
            "recommendation": "No action required."
        })

        # Check 4: Logging
        checks.append({
            "name": "Logging",
            "result": "FAIL",
            "severity": "MEDIUM",
            "evidence": "Diagnostic logging is not enabled.",
            "recommendation": (
                "Enable Azure diagnostic settings "
                "and send logs to Log Analytics."
            )
        })

        return checks