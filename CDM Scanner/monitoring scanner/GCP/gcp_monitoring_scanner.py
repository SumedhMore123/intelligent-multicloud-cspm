
# =================================================
#       GCP MONITORING SECURITY SCANNER
# =================================================

cloud_provider = "Google Cloud Platform"
resource = "production-project"
resource_type = "GCP Monitoring & Logging"

checks = [
    {
        "name": "Cloud Audit Logs",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Cloud Audit Logs are available.",
        "recommendation": "No action required."
    },
    {
        "name": "Logging Configuration",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Cloud Logging is configured.",
        "recommendation": "No action required."
    },
    {
        "name": "Basic Monitoring",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Cloud Monitoring metrics are available.",
        "recommendation": "No action required."
    },
    {
        "name": "Security Event Visibility",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Security event visibility is incomplete.",
        "recommendation": "Configure security event monitoring."
    },
    {
        "name": "Admin Activity Logs",
        "result": "PASS",
        "severity": "HIGH",
        "evidence": "Admin Activity logs are enabled.",
        "recommendation": "No action required."
    },
    {
        "name": "Data Access Logs",
        "result": "FAIL",
        "severity": "HIGH",
        "evidence": "Data Access audit logging is not enabled.",
        "recommendation": "Enable Data Access audit logging."
    },
    {
        "name": "Log Sinks Configuration",
        "result": "PASS",
        "severity": "MEDIUM",
        "evidence": "Log sink configuration is available.",
        "recommendation": "No action required."
    },
    {
        "name": "Log Retention",
        "result": "FAIL",
        "severity": "MEDIUM",
        "evidence": "Log retention configuration needs review.",
        "recommendation": "Configure an appropriate log retention period."
    }
]


# Display scanner heading
print("=" * 48)
print("       GCP MONITORING SECURITY SCANNER")
print("=" * 48)

print(f"\nCloud Provider : {cloud_provider}")
print(f"Resource       : {resource}")
print(f"Resource Type  : {resource_type}")


# Initialize counters
total_checks = len(checks)
passed = 0
failed = 0

high = 0
medium = 0
low = 0


# Execute monitoring checks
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

        # Count severity of failed checks only
        if check["severity"] == "HIGH":
            high += 1
        elif check["severity"] == "MEDIUM":
            medium += 1
        elif check["severity"] == "LOW":
            low += 1


# Calculate security score
security_score = (passed / total_checks) * 100


# Determine overall security status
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

print(f"\nSecurity Score : {security_score:.1f}%")
print(f"Overall Status : {overall_status}")

print("=" * 48)
