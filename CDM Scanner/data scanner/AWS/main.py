from scanner.s3_scanner import S3Scanner


def print_header():
    print("=" * 50)
    print("       AWS CSPM SECURITY SCANNING ENGINE")
    print("=" * 50)

    print()
    print("Cloud Provider : AWS")
    print("Resource       : customer-data-bucket")
    print("Resource Type  : S3 Bucket")
    print()


def print_check(number, result):

    print("-" * 50)

    print(f"CHECK {number:02d}: {result.check_name}")
    print("-" * 50)

    print(f"Result         : {result.result}")
    print(f"Severity       : {result.severity}")
    print(f"Evidence       : {result.evidence}")
    print(f"Recommendation : {result.recommendation}")

    print()


def print_summary(results):

    total_checks = len(results)

    passed = sum(
        1 for result in results
        if result.result == "PASS"
    )

    failed = sum(
        1 for result in results
        if result.result == "FAIL"
    )

    high = sum(
        1 for result in results
        if result.result == "FAIL"
        and result.severity == "HIGH"
    )

    medium = sum(
        1 for result in results
        if result.result == "FAIL"
        and result.severity == "MEDIUM"
    )

    low = sum(
        1 for result in results
        if result.result == "FAIL"
        and result.severity == "LOW"
    )

    security_score = int((passed / total_checks) * 100)

    if failed == 0:
        overall_status = "SECURE"
    else:
        overall_status = "NEEDS ATTENTION"

    print("=" * 50)
    print("SCAN SUMMARY")
    print("=" * 50)

    print()

    print(f"Total Checks   : {total_checks}")
    print(f"Passed         : {passed}")
    print(f"Failed         : {failed}")

    print()

    print(f"HIGH           : {high}")
    print(f"MEDIUM         : {medium}")
    print(f"LOW            : {low}")

    print()

    print(f"Security Score : {security_score}%")

    print()

    print(f"Overall Status : {overall_status}")

    print("=" * 50)


def main():

    bucket_name = "customer-data-bucket"

    scanner = S3Scanner(bucket_name)

    results = scanner.scan()

    print_header()

    for number, result in enumerate(results, start=1):
        print_check(number, result)

    print_summary(results)


if __name__ == "__main__":
    main()