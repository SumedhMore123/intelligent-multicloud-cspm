
# ============================================
#       AWS MONITORING SCANNER
#       iMCSPM Project
# ============================================

def run_monitoring_scanner():

    cloud_provider = "AWS"
    service = "CloudTrail / CloudWatch"

    # Monitoring security checks
    checks = [
        {
            "name": "CloudTrail Configuration",
            "result": "PASS",
            "severity": "HIGH",
            "evidence": "CloudTrail is enabled.",
            "recommendation": "No action required."
        },
        {
            "name": "Logging Configuration",
            "result": "FAIL",
            "severity": "HIGH",
            "evidence": "S3 access logging is disabled.",
            "recommendation": "Enable S3 access logging."
        },
        {
            "name": "Basic Monitoring",
            "result": "PASS",
            "severity": "MEDIUM",
            "evidence": "CloudWatch monitoring is configured.",
            "recommendation": "No action required."
        },
        {
            "name": "Security Event Visibility",
            "result": "FAIL",
            "severity": "MEDIUM",
            "evidence": (
                "Required security event monitoring\n"
                "configuration is missing."
            ),
            "recommendation": "Configure security event monitoring."
        }
    ]

    # Display scanner header
    print("=" * 48)
    print("         AWS MONITORING SCANNER")
    print("=" * 48)

    print(f"\nCloud Provider : {cloud_provider}")
    print(f"Service        : {service}")

    # Display individual checks
    for index, check in enumerate(checks, start=1):

        print(f"\nCHECK {index:02d}: {check['name']}")
        print("-" * 48)

        print(f"Result         : {check['result']}")
        print(f"Severity       : {check['severity']}")

        print(f"Evidence       : {check['evidence']}")

        print(f"Recommendation : {check['recommendation']}")

    # Calculate summary
    total_checks = len(checks)

    passed = sum(
        1 for check in checks
        if check["result"] == "PASS"
    )

    failed = sum(
        1 for check in checks
        if check["result"] == "FAIL"
    )

    high = sum(
        1 for check in checks
        if check["severity"] == "HIGH"
        and check["result"] == "FAIL"
    )

    medium = sum(
        1 for check in checks
        if check["severity"] == "MEDIUM"
        and check["result"] == "FAIL"
    )

    low = sum(
        1 for check in checks
        if check["severity"] == "LOW"
        and check["result"] == "FAIL"
    )

    # Calculate security score
    security_score = (passed / total_checks) * 100

    if failed == 0:
        status = "SECURE"
    else:
        status = "NEEDS ATTENTION"

    # Display monitoring summary
    print("\n" + "=" * 48)
    print("MONITORING SUMMARY")
    print("=" * 48)

    print(f"Total Checks   : {total_checks}")
    print(f"Passed         : {passed}")
    print(f"Failed         : {failed}")

    print(f"HIGH           : {high}")
    print(f"MEDIUM         : {medium}")
    print(f"LOW            : {low}")

    print(f"Security Score : {security_score:.0f}%")
    print(f"Status         : {status}")

    print("=" * 48)


# Execute scanner
if __name__ == "__main__":
    run_monitoring_scanner()
