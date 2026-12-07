
from compliance_scanner import AzureComplianceScanner


def main():

    print("\nStarting Azure Compliance Security Scan...\n")

    scanner = AzureComplianceScanner()

    scanner.run_scan()


if __name__ == "__main__":
    main()
