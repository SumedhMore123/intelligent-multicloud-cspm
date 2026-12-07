from scanner.storage_scanner import StorageScanner
from scanner.report import ReportGenerator


def main():

    # Create scanner
    scanner = StorageScanner()

    # Run security checks
    checks = scanner.run_checks()

    # Generate report
    report = ReportGenerator(
        scanner.resource_name,
        scanner.resource_type,
        checks
    )

    report.generate_report()


if __name__ == "__main__":
    main()