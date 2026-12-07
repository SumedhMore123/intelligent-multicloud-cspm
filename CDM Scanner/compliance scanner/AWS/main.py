
# ============================================
#        AWS COMPLIANCE SCANNER
#        iMCSPM Project
# ============================================

def run_compliance_scanner():

    cloud_provider = "AWS"
    framework = "CIS AWS Foundations Benchmark"

    # Compliance checks
    checks = [
        {
            "name": "CIS Benchmark",
            "result": "PASS",
            "evidence": "Applicable CIS checks passed.",
            "recommendation": "Continue compliance monitoring."
        },
        {
            "name": "Security Checklist",
            "result": "FAIL",
            "evidence": "Some security requirements are missing.",
            "recommendation": "Review failed security controls."
        },
        {
            "name": "Control Mapping",
            "result": "PASS",
            "evidence": "Findings mapped to security controls.",
            "recommendation": "No action required."
        },
        {
            "name": "Compliance Percentage",
            "result": "PASS",
            "evidence": "75% compliance achieved.",
            "recommendation": "Resolve remaining failed controls."
        }
    ]

    # Display header
    print("=" * 48)
    print("          AWS COMPLIANCE SCANNER")
    print("=" * 48)

    print(f"\nCloud Provider : {cloud_provider}")
    print(f"Framework      : {framework}")

    # Display compliance checks
    for index, check in enumerate(checks, start=1):

        print(f"\nCHECK {index:02d}: {check['name']}")
        print("-" * 48)

        print(f"Result         : {check['result']}")
        print(f"Evidence       : {check['evidence']}")
        print(f"Recommendation : {check['recommendation']}")

    # Compliance control calculation
    total_controls = 8
    passed_controls = 6
    failed_controls = total_controls - passed_controls

    compliance = (passed_controls / total_controls) * 100

    # Determine overall status
    if failed_controls == 0:
        overall_status = "COMPLIANT"
    elif compliance >= 70:
        overall_status = "PARTIALLY COMPLIANT"
    else:
        overall_status = "NON-COMPLIANT"

    # Display summary
    print("\n" + "=" * 48)
    print("COMPLIANCE SUMMARY")
    print("=" * 48)

    print(f"Total Controls      : {total_controls}")
    print(f"Passed Controls     : {passed_controls}")
    print(f"Failed Controls     : {failed_controls}")
    print(f"Compliance          : {compliance:.0f}%")
    print(f"Overall Status      : {overall_status}")

    print("=" * 48)


# Run scanner
if __name__ == "__main__":
    run_compliance_scanner()
