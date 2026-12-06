from cloud_credentials import create_aws_session


def test_aws_role_uses_sdk_session_and_temporary_credentials(monkeypatch):
    calls = []

    class FakeSTS:
        def assume_role(self, **kwargs):
            assert kwargs == {
                "RoleArn": "arn:aws:iam::123456789012:role/ReadOnly",
                "RoleSessionName": "IMCSPMReadOnlyScanner",
            }
            return {"Credentials": {
                "AccessKeyId": "temporary-access",
                "SecretAccessKey": "temporary-secret",
                "SessionToken": "temporary-token",
            }}

    class FakeSession:
        def client(self, service):
            assert service == "sts"
            return FakeSTS()

    def fake_session(**kwargs):
        calls.append(kwargs)
        return FakeSession()

    monkeypatch.setattr("cloud_credentials.boto3.Session", fake_session)

    create_aws_session("prod", "us-east-1", "arn:aws:iam::123456789012:role/ReadOnly")

    assert calls == [
        {"profile_name": "prod", "region_name": "us-east-1"},
        {
            "aws_access_key_id": "temporary-access",
            "aws_secret_access_key": "temporary-secret",
            "aws_session_token": "temporary-token",
            "region_name": "us-east-1",
        },
    ]


def test_aws_session_accepts_direct_credentials_without_profile(monkeypatch):
    calls = []

    def fake_session(**kwargs):
        calls.append(kwargs)
        return object()

    monkeypatch.setattr("cloud_credentials.boto3.Session", fake_session)
    create_aws_session(
        region_name="us-east-1",
        aws_credentials={
            "access_key_id": "test-access-key",
            "secret_access_key": "test-secret-key",
        },
    )

    assert calls == [{
        "aws_access_key_id": "test-access-key",
        "aws_secret_access_key": "test-secret-key",
        "region_name": "us-east-1",
    }]
