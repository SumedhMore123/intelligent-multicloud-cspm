class ScanResult:
    def __init__(self, check_name, result, severity, evidence, recommendation):
        self.check_name = check_name
        self.result = result
        self.severity = severity
        self.evidence = evidence
        self.recommendation = recommendation