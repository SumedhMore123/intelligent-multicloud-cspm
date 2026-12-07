from scanner.rules import (
    check_public_access,
    check_encryption,
    check_versioning,
    check_logging
)


class S3Scanner:

    def __init__(self, bucket_name):
        self.bucket_name = bucket_name

    def scan(self):

        results = []

        # CHECK 01
        results.append(check_public_access())

        # CHECK 02
        results.append(check_encryption())

        # CHECK 03
        results.append(check_versioning())

        # CHECK 04
        results.append(check_logging())

        return results