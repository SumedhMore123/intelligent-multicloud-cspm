"""Verify read-only cloud access using credentials already available to the backend."""

import json
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from cloud_credentials import create_aws_session


class CloudConnectionError(RuntimeError):
    """A safe, actionable cloud connection failure."""


def verify_cloud_connection(config, aws_credentials=None):
    provider = config["provider"]
    if provider == "aws":
        return _verify_aws(config, aws_credentials)
    if provider == "azure":
        return _verify_azure(config)
    if provider == "gcp":
        return _verify_gcp(config)
    raise CloudConnectionError("Unsupported cloud provider.")


def discover_cloud_connection(provider, options=None):
    options = options or {}
    if provider == "aws":
        identity, region_name = _aws_identity(options)
        return {
            "provider": "aws",
            "account_id": identity.get("Account", ""),
            "region_name": region_name,
        }
    if provider == "azure":
        return _discover_azure()
    if provider == "gcp":
        return _verify_gcp({})
    raise CloudConnectionError("Unsupported cloud provider.")


def _aws_identity(config, aws_credentials=None):
    client = None
    try:
        if aws_credentials:
            session = create_aws_session(
                profile_name=config.get("profile_name") or None,
                region_name=config.get("region_name") or None,
                role_arn=config.get("role_arn") or None,
                aws_credentials=aws_credentials,
            )
        else:
            session = create_aws_session(
                profile_name=config.get("profile_name") or None,
                region_name=config.get("region_name") or None,
                role_arn=config.get("role_arn") or None,
            )
        client = session.client("sts")
        identity = client.get_caller_identity()
    except (NoCredentialsError, ProfileNotFound) as error:
        raise CloudConnectionError(
            "AWS credentials were not found. Configure an AWS CLI profile or the "
            "default AWS credential chain on the dashboard host."
        ) from error
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "AccessDenied")
        if code in {
            "InvalidClientTokenId",
            "ExpiredToken",
            "ExpiredTokenException",
            "UnrecognizedClientException",
        }:
            if aws_credentials:
                raise CloudConnectionError(
                    f"AWS rejected the directly entered credentials ({code}). "
                    "Confirm the Access Key ID and Secret Access Key are an active, "
                    "matching IAM access-key pair. Direct entry does not support "
                    "temporary STS, SSO, or assumed-role credentials because they "
                    "also require a session token; use AWS CLI or SDK credentials "
                    "for those. Do not use your AWS console password or Google sign-in credentials."
                ) from error
            raise CloudConnectionError(
                f"AWS rejected the configured credentials ({code}). Check them with "
                "`aws sts get-caller-identity` using the selected profile. For AWS "
                "SSO, refresh with `aws sso login --profile <profile>` and select "
                "that profile under Advanced. If using the default credential chain, "
                "check for stale AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, or "
                "AWS_SESSION_TOKEN environment variables."
            ) from error
        raise CloudConnectionError(
            f"AWS rejected the identity check ({code}). Verify the profile and, "
            "if supplied, the role trust and sts:AssumeRole permission."
        ) from error
    except BotoCoreError as error:
        raise CloudConnectionError(
            "The AWS SDK could not establish credentials. Check the configured "
            "profile and local AWS credential chain."
        ) from error
    finally:
        if client:
            client.close()
    return identity, session.region_name or ""


def _verify_aws(config, aws_credentials=None):
    if config.get("credential_mode") == "direct" and not aws_credentials:
        raise CloudConnectionError(
            "Direct AWS credentials are not available in memory. Re-enter them in Settings."
        )
    identity, _ = _aws_identity(config, aws_credentials)
    queue_url = config.get("event_queue_url")
    if queue_url:
        hostname = urlsplit(queue_url).hostname or ""
        queue_region = hostname.split(".")[1] if hostname.startswith("sqs.") else None
        client = None
        try:
            if aws_credentials:
                session = create_aws_session(
                    region_name=queue_region or config.get("region_name") or None,
                    role_arn=config.get("role_arn") or None,
                    aws_credentials=aws_credentials,
                )
            else:
                session = create_aws_session(
                    profile_name=config.get("profile_name") or None,
                    region_name=queue_region or config.get("region_name") or None,
                    role_arn=config.get("role_arn") or None,
                )
            client = session.client("sqs")
            client.get_queue_attributes(
                QueueUrl=queue_url,
                AttributeNames=["QueueArn"],
            )
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "AccessDenied")
            raise CloudConnectionError(
                f"AWS could not verify the Security Hub event queue ({code}). "
                "Check the queue URL and grant sqs:GetQueueAttributes, "
                "sqs:ReceiveMessage, and sqs:DeleteMessage."
            ) from error
        except BotoCoreError as error:
            raise CloudConnectionError(
                "The AWS SDK could not verify the Security Hub event queue. "
                "Check the queue region and AWS credentials."
            ) from error
        finally:
            if client:
                client.close()
    return {"provider": "aws", "account_id": identity.get("Account", "")}


def _discover_azure():
    try:
        from azure.core.exceptions import AzureError
        from azure.identity import DefaultAzureCredential
    except ImportError as error:
        raise CloudConnectionError(
            "Azure discovery requires azure-identity. Install the project requirements."
        ) from error

    credential = None
    try:
        credential = DefaultAzureCredential()
        token = credential.get_token("https://management.azure.com/.default")
        request = Request(
            "https://management.azure.com/subscriptions?api-version=2022-12-01",
            headers={
                "Authorization": f"Bearer {token.token}",
                "Accept": "application/json",
            },
        )
        with urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        subscriptions = payload.get("value", []) if isinstance(payload, dict) else []
        if not isinstance(subscriptions, list):
            raise CloudConnectionError("Azure returned an invalid subscription list.")
    except HTTPError as error:
        if error.code == 403:
            raise CloudConnectionError(
                "Azure could not list subscriptions. Run az login and verify the "
                "identity can read the target subscription."
            ) from error
        raise CloudConnectionError(
            f"Azure subscription discovery failed (HTTP {error.code})."
        ) from error
    except (AzureError, URLError, TimeoutError, OSError, UnicodeDecodeError, ValueError) as error:
        raise CloudConnectionError(
            "Azure authentication or subscription discovery failed. Run az login "
            "on the dashboard host."
        ) from error
    finally:
        if credential:
            credential.close()

    return {
        "provider": "azure",
        "subscriptions": [
            {
                "subscription_id": item["subscriptionId"],
                "display_name": item.get("displayName") or item["subscriptionId"],
            }
            for item in subscriptions
            if isinstance(item, dict)
            and isinstance(item.get("subscriptionId"), str)
            and item.get("state", "Enabled") == "Enabled"
        ],
    }


def _verify_azure(config):
    try:
        from azure.core.exceptions import AzureError
        from azure.identity import DefaultAzureCredential
    except ImportError as error:
        raise CloudConnectionError(
            "Azure verification requires azure-identity. Install the project requirements."
        ) from error

    credential = None
    try:
        credential = DefaultAzureCredential()
        subscription_id = quote(config["subscription_id"], safe="")
        token = credential.get_token("https://management.azure.com/.default")
        request = Request(
            "https://management.azure.com/subscriptions/"
            f"{subscription_id}?api-version=2022-12-01",
            headers={
                "Authorization": f"Bearer {token.token}",
                "Accept": "application/json",
            },
        )
        with urlopen(request, timeout=10) as response:
            subscription = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        if error.code == 403:
            raise CloudConnectionError(
                "Azure denied access to this subscription. Assign the Reader role "
                "to the identity used by Azure CLI or DefaultAzureCredential."
            ) from error
        raise CloudConnectionError(
            f"Azure subscription verification failed (HTTP {error.code})."
        ) from error
    except (AzureError, URLError, TimeoutError, OSError, UnicodeDecodeError, ValueError) as error:
        raise CloudConnectionError(
            "Azure authentication or subscription verification failed. Run az login "
            "on the dashboard host and check the subscription ID."
        ) from error
    finally:
        if credential:
            credential.close()

    return {
        "provider": "azure",
        "subscription_id": config["subscription_id"],
        "subscription_name": subscription.get("displayName", ""),
    }


def _verify_gcp(config):
    try:
        import google.auth
        from google.api_core.exceptions import Forbidden, GoogleAPIError
        from google.auth.exceptions import DefaultCredentialsError
        from google.cloud import compute_v1
    except ImportError as error:
        raise CloudConnectionError(
            "GCP verification requires google-cloud-compute. Install the project requirements."
        ) from error

    client = None
    try:
        credentials, default_project_id = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        project_id = config.get("project_id") or default_project_id
        if not project_id:
            raise CloudConnectionError(
                "GCP credentials were found, but no default project could be detected. "
                "Set a project with gcloud config set project or GOOGLE_CLOUD_PROJECT."
            )
        client = compute_v1.NetworksClient(credentials=credentials)
        next(iter(client.list(request={"project": project_id, "page_size": 1})), None)
    except DefaultCredentialsError as error:
        raise CloudConnectionError(
            "GCP credentials were not found. Run gcloud auth application-default login "
            "on the dashboard host."
        ) from error
    except Forbidden as error:
        raise CloudConnectionError(
            "GCP denied network inventory access. Grant Compute Viewer on the project "
            "to the identity used by Application Default Credentials."
        ) from error
    except GoogleAPIError as error:
        raise CloudConnectionError(
            "GCP project verification failed. Check the project ID, Compute API, "
            "and Application Default Credentials."
        ) from error
    finally:
        if client:
            client.close()

    return {"provider": "gcp", "project_id": project_id}
