
# =================================================
#       GCP COMPLIANCE SECURITY SCANNER
# =================================================

cloud_provider = "Google Cloud Platform"
framework = "CIS Google Cloud Platform Foundations Benchmark"

checks = [
    {
        "name": "CIS Benchmark Assessment",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Applicable CIS benchmark checks passed.",
        "recommendation": "Continue regular compliance assessment."
    },
    {
        "name": "Security Checklist",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "General security checklist requirements passed.",
        "recommendation": "No action required."
    },
    {
        "name": "Control Mapping",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Security findings are mapped to controls.",
        "recommendation": "Maintain control mapping records."
    },
    {
        "name": "Compliance Status",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Compliance status calculation completed.",
        "recommendation": "Continue compliance monitoring."
    },
    {
        "name": "Storage Security Compliance",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Public storage access control is non-compliant.",
        "recommendation": "Enforce storage access restrictions."
    },
    {
        "name": "Encryption Compliance",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Storage encryption requirements are satisfied.",
        "recommendation": "No action required."
    },
    {
        "name": "Logging Compliance",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Required Data Access audit logs are missing.",
        "recommendation": "Enable required audit logging."
    },
    {
        "name": "Access Control Compliance",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Uniform bucket-level access requirement is not satisfied.",
        "recommendation": "Enable uniform bucket-level access."
    }
]


# Display heading
print("=" * 48)
print("       GCP COMPLIANCE SECURITY SCANNER")
print("=" * 48)

print(f"\nCloud Provider : {cloud_provider}")
print("Framework      : CIS Google Cloud Platform")
print("                 Foundations Benchmark")


# Initialize counters
total_checks = len(checks)
passed = 0
failed = 0

high = 0
medium = 0
low = 0


# Run compliance checks
for index, check in enumerate(checks, start=1):

    print(f"\nCHECK {index:02}: {check['name']}")
    print(f"Result         : {check['result']}")
    print(f"Severity       : {check['severity']}")
    print(f"Evidence       : {check['evidence']}")
    print(f"Recommendation : {check['recommendation']}")

    if check["result"] == "PASS":
        passed += 1

    else:
        failed += 1

        # Count severity of failed checks
        if check["severity"] == "HIGH":
            high += 1
        elif check["severity"] == "MEDIUM":
            medium += 1
        elif check["severity"] == "LOW":
            low += 1


# Calculate compliance score
compliance_score = (passed / total_checks) * 100


# Determine compliance status
if failed == 0:
    overall_status = "COMPLIANT"
elif compliance_score >= 60:
    overall_status = "PARTIALLY COMPLIANT"
else:
    overall_status = "NON-COMPLIANT"


# Display summary
print("\n" + "-" * 48)
print("SUMMARY")
print("-" * 48)

print(f"Total Checks   : {total_checks}")
print(f"Passed         : {passed}")
print(f"Failed         : {failed}")
print(f"HIGH           : {high}")
print(f"MEDIUM         : {medium}")
print(f"LOW            : {low}")

print(f"\nCompliance Score : {compliance_score:.1f}%")
print(f"Overall Status   : {overall_status}")

print("=" * 48)
