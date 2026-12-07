
class AzureComplianceScanner:

    def __init__(self):

        self.cloud_provider = "Microsoft Azure"

        self.framework = (
            "CIS Microsoft Azure Foundations\n"
            "                 Benchmark"
        )

        # Compliance security checks
        self.checks = [

            {
                "name": "CIS Benchmark",
                "result": "PASS",
                "evidence": "Applicable CIS checks passed.",
                "recommendation":
                    "Continue compliance monitoring."
            },

            {
                "name": "Security Checklist",
                "result": "FAIL",
                "evidence":
                    "Some security requirements are missing.",
                "recommendation":
                    "Review failed security controls."
            },

            {
                "name": "Control Mapping",
                "result": "PASS",
                "evidence":
                    "Findings mapped to security controls.",
                "recommendation":
                    "No action required."
            },

            {
                "name": "Compliance Assessment",
                "result": "FAIL",
                "evidence":
                    "Some applicable controls are non-compliant.",
                "recommendation":
                    "Resolve failed controls."
            }
        ]

    def run_scan(self):

        print("=" * 48)
        print("      AZURE COMPLIANCE SECURITY SCANNER")
        print("=" * 48)

        print("\nCloud Provider :",
              self.cloud_provider)

        print("Framework      :",
              self.framework)

        for index, check in enumerate(
                self.checks, start=1):

            print(f"\nCHECK {index:02}: {check['name']}")

            print("Result         :", check["result"])

            print("Evidence       :", check["evidence"])

            print("Recommendation :",
                  check["recommendation"])

        self.generate_summary()

    def generate_summary(self):

        total = len(self.checks)

        passed = sum(
            1 for check in self.checks
            if check["result"] == "PASS"
        )

        failed = sum(
            1 for check in self.checks
            if check["result"] == "FAIL"
        )

        score = (passed / total) * 100 if total else 0

        if failed == 0:
            status = "COMPLIANT"
        elif passed == 0:
            status = "NON-COMPLIANT"
        else:
            status = "PARTIALLY COMPLIANT"

        print("\n" + "-" * 48)
        print("SUMMARY")
        print("-" * 48)

        print(f"Total Checks        : {total}")
        print(f"Passed              : {passed}")
        print(f"Failed              : {failed}")
        print(f"Compliance Score    : {score:.0f}%")
        print(f"Compliance Status   : {status}")

        print("=" * 48)
