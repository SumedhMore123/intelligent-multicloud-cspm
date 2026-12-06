"""Create AWS SDK sessions without persisting credential material."""

import boto3


def create_aws_session(profile_name=None, region_name=None, role_arn=None, aws_credentials=None):
    if aws_credentials:
        session_options = {
            "aws_access_key_id": aws_credentials["access_key_id"],
            "aws_secret_access_key": aws_credentials["secret_access_key"],
            "region_name": region_name or None,
        }
    else:
        session_options = {
            "profile_name": profile_name or None,
            "region_name": region_name or None,
        }
    session = boto3.Session(**session_options)
    if not role_arn:
        return session

    credentials = session.client("sts").assume_role(
        RoleArn=role_arn,
        RoleSessionName="IMCSPMReadOnlyScanner",
    )["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=region_name or None,
    )
