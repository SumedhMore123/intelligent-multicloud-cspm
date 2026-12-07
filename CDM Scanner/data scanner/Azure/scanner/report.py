class ReportGenerator:

    def __init__(self, resource_name, resource_type, checks):
        self.resource_name = resource_name
        self.resource_type = resource_type
        self.checks = checks

    def generate_report(self):

        total = len(self.checks)

        passed = sum(
            1 for check in self.checks
            if check["result"] == "PASS"
        )

        failed = sum(
            1 for check in self.checks
            if check["result"] == "FAIL"
        )

        high = sum(
            1 for check in self.checks
            if check["result"] == "FAIL"
            and check["severity"] == "HIGH"
        )

        medium = sum(
            1 for check in self.checks
            if check["result"] == "FAIL"
            and check["severity"] == "MEDIUM"
        )

        low = sum(
            1 for check in self.checks
            if check["result"] == "FAIL"
            and check["severity"] == "LOW"
        )

        security_score = int((passed / total) * 100)

        if failed == 0:
            overall_status = "SECURE"
        else:
            overall_status = "NEEDS ATTENTION"

        print("=" * 50)
        print("       AZURE CSPM SECURITY SCANNING ENGINE")
        print("=" * 50)

        print()
        print("Cloud Provider : Microsoft Azure")
        print(f"Resource       : {self.resource_name}")
        print(f"Resource Type  : {self.resource_type}")

        print()

        for index, check in enumerate(self.checks, start=1):

            print("-" * 50)
            print(f"CHECK {index:02d}: {check['name']}")
            print("-" * 50)

            print(f"Result         : {check['result']}")
            print(f"Severity       : {check['severity']}")
            print(f"Evidence       : {check['evidence']}")

            recommendation = check["recommendation"]

            # Wrap long recommendation text
            if len(recommendation) > 55:
                words = recommendation.split()
                line1 = ""
                line2 = ""

                for word in words:
                    if len(line1) + len(word) + 1 <= 55:
                        line1 += word + " "
                    else:
                        line2 += word + " "

                print(f"Recommendation : {line1.strip()}")
                if line2:
                    print(f"                 {line2.strip()}")
            else:
                print(f"Recommendation : {recommendation}")

            print()

        print("=" * 50)
        print("                    SUMMARY")
        print("=" * 50)

        print()

        print(f"Total Checks   : {total}")
        print(f"Passed         : {passed}")
        print(f"Failed         : {failed}")

        print()

        print(f"HIGH           : {high}")
        print(f"MEDIUM         : {medium}")
        print(f"LOW            : {low}")

        print()

        print(f"Security Score : {security_score}%")
        print(f"Overall Status : {overall_status}")

        print("=" * 50)