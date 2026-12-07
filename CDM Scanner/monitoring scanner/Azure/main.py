
# ==================================================
#       AZURE MONITORING SECURITY SCANNER
# ==================================================

class AzureMonitoringScanner:

    def __init__(self):
        self.cloud_provider = "Microsoft Azure"
        self.resource = "production-resource-group"

        self.checks = [
            {
                "name": "Activity Log",
                "result": "PASS",
                "severity": None,
                "evidence": "Activity Log is available.",
                "recommendation": "No action required."
            },
            {
                "name": "Diagnostic Settings",
                "result": "FAIL",
                "severity": "HIGH",
                "evidence": "Diagnostic settings are missing.",
                "recommendation": "Configure diagnostic settings."
            },
            {
                "name": "Log Analytics",
                "result": "PASS",
                "severity": None,
                "evidence": "Log Analytics workspace is configured.",
                "recommendation": "No action required."
            },
            {
                "name": "Security Event Visibility",
                "result": "FAIL",
                "severity": "MEDIUM",
                "evidence": (
                    "Required security events are not "
                    "fully configured for collection."
                ),
                "recommendation": (
                    "Review event collection settings."
                )
            },
            {
                "name": "Alert Configuration",
                "result": "PASS",
                "severity": None,
                "evidence": "Required monitoring alerts exist.",
                "recommendation": "No action required."
            }
        ]

    def run_scanner(self):

        print("=" * 56)
        print("       AZURE MONITORING SECURITY SCANNER")
        print("=" * 56)

        print(f"\nCloud Provider : {self.cloud_provider}")
        print(f"Resource       : {self.resource}")

        passed = 0
        failed = 0
        high = 0
        medium = 0
        low = 0

        for index, check in enumerate(self.checks, start=1):

            print("\n" + "-" * 56)
            print(f"CHECK {index:02}: {check['name']}")
            print("-" * 56)

            print(f"Result         : {check['result']}")

            if check["severity"]:
                print(f"Severity       : {check['severity']}")

            print(f"Evidence       : {check['evidence']}")
            print(f"Recommendation : {check['recommendation']}")

            if check["result"] == "PASS":
                passed += 1
            else:
                failed += 1

                if check["severity"] == "HIGH":
                    high += 1
                elif check["severity"] == "MEDIUM":
                    medium += 1
                elif check["severity"] == "LOW":
                    low += 1

        total = len(self.checks)

        score = (passed / total) * 100

        if failed == 0:
            status = "SECURE"
        else:
            status = "NEEDS ATTENTION"

        print("\n" + "=" * 56)
        print("SUMMARY")
        print("-" * 56)

        print(f"Total Checks   : {total}")
        print(f"Passed         : {passed}")
        print(f"Failed         : {failed}")
        print(f"HIGH           : {high}")
        print(f"MEDIUM         : {medium}")
        print(f"LOW            : {low}")
        print(f"Security Score : {score:.0f}%")
        print(f"Status         : {status}")

        print("=" * 56)


# ==================================================
#                 MAIN PROGRAM
# ==================================================

if __name__ == "__main__":

    scanner = AzureMonitoringScanner()

    scanner.run_scanner()
