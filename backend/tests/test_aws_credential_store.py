from backend import aws_credential_store


def test_aws_credentials_are_copied_and_cleared():
    subject = "credential-store-test"
    credentials = {
        "access_key_id": "test-access-key",
        "secret_access_key": "test-secret-key",
    }
    try:
        aws_credential_store.store(subject, credentials)
        credentials["secret_access_key"] = "changed"

        assert aws_credential_store.get(subject) == {
            "access_key_id": "test-access-key",
            "secret_access_key": "test-secret-key",
        }
        aws_credential_store.clear(subject)
        assert aws_credential_store.get(subject) is None
    finally:
        aws_credential_store.clear(subject)


def test_aws_credentials_expire_with_session_ttl(monkeypatch):
    subject = "credential-expiration-test"
    now = [100.0]
    monkeypatch.setattr(aws_credential_store.time, "monotonic", lambda: now[0])
    try:
        aws_credential_store.store(subject, {
            "access_key_id": "test-access-key",
            "secret_access_key": "test-secret-key",
        })
        now[0] += aws_credential_store.SESSION_TTL

        assert aws_credential_store.get(subject) is None
    finally:
        aws_credential_store.clear(subject)
