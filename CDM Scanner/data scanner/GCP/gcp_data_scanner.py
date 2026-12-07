
# ================================================
#          GCP DATA SECURITY SCANNER
# ================================================

cloud_provider = "Google Cloud Platform"
resource = "customer-data-storage"
resource_type = "Cloud Storage Bucket"

checks = [
    {
        "name": "Public Storage Detection",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Bucket allows public access.",
        "recommendation": "Enable Public Access Prevention."
    },
    {
        "name": "Encryption Status",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Bucket encryption is enabled.",
        "recommendation": "No action required."
    },
    {
        "name": "Object Versioning",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Object versioning is enabled.",
        "recommendation": "No action required."
    },
    {
        "name": "Access Configuration",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Uniform bucket-level access is disabled.",
        "recommendation": "Enable uniform bucket-level access."
    },
    {
        "name": "Public Access Prevention",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Public access prevention is not enforced.",
        "recommendation": "Enforce public access prevention."
    },
    {
        "name": "Customer-Managed Encryption",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Customer-managed encryption key is configured.",
        "recommendation": "No action required."
    },
    {
        "name": "Soft Delete Protection",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Soft delete protection is enabled.",
        "recommendation": "No action required."
    },
    {
        "name": "Bucket Retention Policy",
        "result": "FAIL",
        "severity": "MEDIUM",
        "evidence": "Bucket retention policy is not configured.",
        "recommendation": "Configure an appropriate retention policy."
    }
]


# Display scanner heading
print("=" * 48)
print("          GCP DATA SECURITY SCANNER")
print("=" * 48)

print(f"\nCloud Provider : {cloud_provider}")
print(f"Resource       : {resource}")
print(f"Resource Type  : {resource_type}")

# Summary counters
total_checks = len(checks)
passed = 0
failed = 0

high = 0
medium = 0
low = 0

# Display all security checks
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

        # Count severity only for failed checks
        if check["severity"] == "HIGH":
            high += 1
        elif check["severity"] == "MEDIUM":
            medium += 1
        elif check["severity"] == "LOW":
            low += 1


# Calculate security score
security_score = (passed / total_checks) * 100

# Determine overall status
if failed == 0:
    overall_status = "SECURE"
else:
    overall_status = "NEEDS ATTENTION"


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

print(f"\nSecurity Score : {security_score:.0f}%")
print(f"Overall Status : {overall_status}")

print("=" * 48)
