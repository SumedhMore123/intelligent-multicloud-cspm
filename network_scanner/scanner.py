import os
from concurrent.futures import ThreadPoolExecutor

from .analysis import analyze_network
from .aws_client import get_ec2_client
from .azure_collector import collect_azure_inventory
from .collectors import CollectorError, collect_aws_inventory
from .gcp_collector import collect_gcp_inventory
from .rules.rdp import check_rdp_rule
from .rules.ssh import check_ssh_rule
from .models.network import NetworkInventory
from cloud_credentials import create_aws_session
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound


RULES = (check_ssh_rule, check_rdp_rule)


class NetworkScanError(RuntimeError):
    """A readable, actionable network scan failure."""


def scan_security_groups(ec2_client=None):
    """Scan AWS security groups and return canonical Finding objects."""
    ec2 = ec2_client or get_ec2_client()
    try:
        response = ec2.describe_security_groups()
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "AWS error")
        message = error.response.get("Error", {}).get("Message", "AWS rejected the request")
        raise NetworkScanError(
            f"AWS denied network scan ({code}): {message}. "
            "Grant read-only permission: ec2:DescribeSecurityGroups."
        ) from error
    except (NoCredentialsError, ProfileNotFound) as error:
        raise NetworkScanError(
            "AWS credentials are unavailable. Configure an AWS CLI profile or "
            "the standard boto3 credential chain, then retry the scan."
        ) from error
    findings = []

    for security_group in response.get("SecurityGroups", []):
        for rule in security_group.get("IpPermissions", []):
            for check_rule in RULES:
                finding = check_rule(rule, security_group)
                if finding is not None:
                    findings.append(finding)

    return findings


def _scan_provider(provider, config):
    provider = provider.lower()
    if provider == "aws":
        profile_name = config.get("profile_name")
        region_name = config.get("region_name")
        aws_credentials = config.get("aws_credentials")
        if aws_credentials:
            session = create_aws_session(
                profile_name=profile_name,
                region_name=region_name,
                role_arn=config.get("role_arn"),
                aws_credentials=aws_credentials,
            )
        else:
            session = create_aws_session(
                profile_name=profile_name,
                region_name=region_name,
                role_arn=config.get("role_arn"),
            )
        try:
            configured_ec2 = config.get("ec2_client")
            configured_elbv2 = config.get("elbv2_client")
            configured_elb = config.get("elb_client")
            if configured_ec2 is not None or region_name:
                region = region_name or getattr(
                    getattr(configured_ec2, "meta", None), "region_name", ""
                )
                inventory = collect_aws_inventory(
                    configured_ec2 or session.client("ec2"),
                    configured_elbv2 or session.client("elbv2"),
                    configured_elb or session.client("elb"),
                )
                for resource in inventory.resources:
                    resource.region = region
                return inventory

            discovery_region = getattr(session, "region_name", None) or "us-east-1"
            discovery_client = session.client("ec2", region_name=discovery_region)
            regions = discovery_client.describe_regions(AllRegions=True).get("Regions", [])
        except (NoCredentialsError, ProfileNotFound) as error:
            raise CollectorError(
                "AWS credentials are unavailable. Configure an AWS profile or the "
                "standard boto3 credential chain."
            ) from error
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "AWS error")
            message = error.response.get("Error", {}).get("Message", "AWS rejected the request")
            raise CollectorError(
                f"AWS region discovery failed ({code}): {message}. "
                "Grant read-only permission: ec2:DescribeRegions, or set a region "
                "explicitly in Cloud Connections."
            ) from error
        enabled_regions = sorted(
            region["RegionName"]
            for region in regions
            if region.get("RegionName")
            and region.get("OptInStatus") in {"opt-in-not-required", "opted-in"}
        )
        if not enabled_regions:
            raise CollectorError(
                "AWS region discovery returned no enabled regions. Verify the AWS "
                "account's region opt-in status and ec2:DescribeRegions permission."
            )
        unknown_regions = [
            region["RegionName"]
            for region in regions
            if region.get("RegionName")
            and region.get("OptInStatus") not in {
                "opt-in-not-required", "opted-in", "not-opted-in",
            }
        ]
        inventory = NetworkInventory()
        inventory.coverage_errors.extend(
            f"AWS region {region} was not scanned because its opt-in status "
            "could not be determined."
            for region in unknown_regions
        )
        region_errors = []
        successful_regions = 0
        for region in enabled_regions:
            try:
                collected = collect_aws_inventory(
                    session.client("ec2", region_name=region),
                    session.client("elbv2", region_name=region),
                    session.client("elb", region_name=region),
                )
            except Exception as error:
                region_errors.append(f"{region}: {error}")
                continue
            successful_regions += 1
            for resource in collected.resources:
                resource.region = region
            inventory.resources.extend(collected.resources)
            inventory.rules.extend(collected.rules)
            inventory.coverage_errors.extend(collected.coverage_errors)
        if not successful_regions:
            raise CollectorError(
                "AWS network inventory collection failed in every enabled region: "
                + "; ".join(region_errors)
            )
        inventory.coverage_errors.extend(
            f"AWS region {error}" for error in region_errors
        )
        return inventory
    if provider == "azure":
        subscription_id = config.get("subscription_id") or os.getenv("AZURE_SUBSCRIPTION_ID")
        if not subscription_id:
            raise CollectorError(
                "Azure scanning requires subscription_id or AZURE_SUBSCRIPTION_ID."
            )
        return collect_azure_inventory(subscription_id, config.get("clients"))
    if provider == "gcp":
        project_id = config.get("project_id") or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT")
        if not project_id:
            raise CollectorError(
                "GCP scanning requires project_id, GOOGLE_CLOUD_PROJECT, or GCLOUD_PROJECT."
            )
        return collect_gcp_inventory(
            project_id,
            config.get("clients"),
            config.get("organization_id"),
        )
    raise CollectorError(f"Unsupported cloud provider: {provider}")


def scan_network(provider="aws", **config):
    """Scan one cloud or all configured clouds without actively probing targets."""
    provider = str(provider).lower()
    configured_providers = config.get("providers")
    if provider == "all":
        if isinstance(configured_providers, dict) and configured_providers:
            provider_names = tuple(
                name for name in ("aws", "azure", "gcp")
                if name in configured_providers
            )
        else:
            provider_names = ("aws", "azure", "gcp")
    else:
        provider_names = (provider,)
    if not provider_names:
        raise CollectorError("No supported cloud providers are configured for network scan.")
    inventory = NetworkInventory()
    provider_errors = {}
    successful_providers = []

    def collect_provider(provider_name):
        provider_config = {
            key: value for key, value in config.items()
            if key != "providers"
        }
        provider_config.update(config.get("providers", {}).get(provider_name, {}))
        try:
            return provider_name, _scan_provider(provider_name, provider_config), None
        except CollectorError as error:
            return provider_name, None, str(error)
        except Exception as error:
            return provider_name, None, f"Unexpected provider collection error: {error}"

    if provider == "all":
        with ThreadPoolExecutor(max_workers=len(provider_names)) as executor:
            results = list(executor.map(collect_provider, provider_names))
    else:
        results = [collect_provider(provider_names[0])]

    for provider_name, collected, error in results:
        if error is not None:
            provider_errors[provider_name.upper()] = error
            continue
        if collected is None:
            provider_errors[provider_name.upper()] = "Provider collector returned no inventory."
            continue
        inventory.resources.extend(collected.resources)
        inventory.rules.extend(collected.rules)
        inventory.coverage_errors.extend(collected.coverage_errors)
        successful_providers.append(provider_name.upper())

    if not successful_providers:
        messages = "; ".join(
            f"{cloud}: {message}" for cloud, message in provider_errors.items()
        )
        raise CollectorError(messages or f"No cloud provider was scanned for {provider!r}.")

    findings, summary = analyze_network(inventory)
    resource_types = {
        resource.resource_id: resource.resource_type
        for resource in inventory.resources
    }
    return {
        "provider": provider.upper() if provider != "all" else "MULTI",
        "providers_scanned": successful_providers,
        "provider_errors": provider_errors,
        "coverage_errors": inventory.coverage_errors,
        "findings": [
            {
                **finding.to_dict(),
                "resource_type": resource_types.get(finding.resource_id, "NetworkResource"),
            }
            for finding in findings
        ],
        "resources": [
            {
                "resource_type": resource.resource_type,
                "provider": resource.provider,
                "resource_id": resource.resource_id,
                "region": resource.region,
                "network_id": resource.network_id,
                "subnet_id": resource.subnet_id,
                "associated_ips": resource.associated_ips,
                "attributes": resource.attributes,
            }
            for resource in inventory.resources
        ],
        "summary": summary,
        "outcome": (
            "PARTIAL" if provider_errors or inventory.coverage_errors else "SUCCESS"
        ),
    }


def print_rule(rule):
    print(f"Protocol: {rule['IpProtocol']}")
    print(f"From Port: {rule.get('FromPort')}")
    print(f"To Port: {rule.get('ToPort')}")

    for ip_range in rule["IpRanges"]:
        print(f"Source IPv4: {ip_range['CidrIp']}")

    for ipv6_range in rule["Ipv6Ranges"]:
        print(f"Source IPv6: {ipv6_range['CidrIpv6']}")

    for group in rule["UserIdGroupPairs"]:
        print(f"Source Security Group: {group['GroupId']}")

    for prefix in rule["PrefixListIds"]:
        print(f"Source Prefix List: {prefix['PrefixListId']}")

    print("---")


def main():
    for finding in scan_security_groups():
        print(f"[SECURITY FINDING] {finding.rule_id}: {finding.description}")
        print(finding.to_dict())


if __name__ == "__main__":
    main()