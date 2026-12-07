from types import SimpleNamespace as NS
from spidy_cloud_connector_architecture import (
    ConnectorPolicy, ConnectorRegistry, SpidyCloudConnectorArchitecture
)
from spidy_gcp_connector import GCPReadOnlyConnector

def obj(**kwargs):
    return NS(**kwargs)

vm = obj(
    name="vm-demo", zone="https://www.googleapis.com/compute/v1/projects/demo/zones/asia-south1-a",
    machine_type="https://www.googleapis.com/compute/v1/projects/demo/zones/asia-south1-a/machineTypes/e2-medium",
    status="RUNNING", labels={"environment":"test"},
    network_interfaces=[obj(network_i_p="10.0.0.4", network="global/networks/default",
                             access_configs=[obj(nat_i_p="203.0.113.8")])],
    service_accounts=[obj(email="vm-sa@demo.iam.gserviceaccount.com")]
)
firewall = obj(
    name="allow-public-ssh", direction="INGRESS", disabled=False,
    network="global/networks/default", priority=1000,
    source_ranges=["0.0.0.0/0"], target_tags=["ssh-server"],
    allowed=[obj(IPProtocol="tcp", ports=["22"])]
)
public_bucket_policy = NS(bindings=[
    NS(role="roles/storage.objectViewer", members=["allUsers"])
])
bucket_public = obj(
    name="spidy-public-demo", location="ASIA-SOUTH1", storage_class="STANDARD",
    labels={"env":"test"},
    iam_configuration=obj(public_access_prevention="inherited",
                          uniform_bucket_level_access_enabled=False),
    versioning=obj(enabled=True), retention_policy=None, default_kms_key_name=None,
    reload=lambda: None,
    get_iam_policy=lambda requested_policy_version=3: public_bucket_policy
)
bucket_private = obj(
    name="spidy-private-demo", location="ASIA-SOUTH1", storage_class="STANDARD",
    labels={},
    iam_configuration=obj(public_access_prevention="enforced",
                          uniform_bucket_level_access_enabled=True),
    versioning=obj(enabled=False), retention_policy=None, default_kms_key_name=None,
    reload=lambda: None,
    get_iam_policy=lambda requested_policy_version=3: NS(bindings=[
        NS(role="roles/storage.objectViewer", members=["user:analyst@example.com"])
    ])
)
project_policy = NS(bindings=[
    NS(role="roles/viewer", members=["allUsers"]),
    NS(role="roles/owner", members=["allAuthenticatedUsers"])
])

class FakeCompute:
    def aggregated_list(self, request):
        return [("zones/asia-south1-a", NS(instances=[vm]))]

class FakeFirewalls:
    def list(self, project):
        return [firewall]

class FakeStorage:
    def list_buckets(self, project, max_results=None):
        return [bucket_public, bucket_private]

class FakeIAM:
    def get_project(self, request):
        return NS(state="ACTIVE", name=request["name"])
    def get_iam_policy(self, request):
        return project_policy

clients = {
    "compute": FakeCompute(),
    "firewalls": FakeFirewalls(),
    "storage": FakeStorage(),
    "iam": FakeIAM()
}
def factory(service, project_id):
    return clients[service]

connector = GCPReadOnlyConnector(
    project_id="demo-project",
    policy=ConnectorPolicy(),
    client_factory=factory
)
assert connector.connect().connected is True

resources = connector.list_resources()
assert {r.resource_type for r in resources} == {
    "compute_instance", "vpc_firewall_rule", "cloud_storage_bucket"
}

findings = connector.list_findings()
titles = [f.title.lower() for f in findings]
assert any("firewall allows public ingress" in title for title in titles)
assert any("bucket iam policy contains public" in title for title in titles)
assert any("uniform bucket-level access is disabled" in title for title in titles)
assert any("project iam policy grants" in title for title in titles)

# Enforced PAP suppresses a bucket-level public IAM binding exposure finding.
assert not any(f.resource_id == "gs://spidy-private-demo" and "public principals" in f.title.lower()
               for f in findings)

registry = ConnectorRegistry()
registry.register(connector)
orchestrator = SpidyCloudConnectorArchitecture(registry, ConnectorPolicy())
assert len(orchestrator.inventory("GCP")) == 4  # 1 VM + 1 firewall + 2 buckets
assert len(orchestrator.findings("GCP")) >= 4
assert orchestrator.verify_audit()

try:
    connector.execute_remediation({"action":"update"})
except PermissionError:
    pass
else:
    raise AssertionError("GCP write operations were not blocked")

try:
    ConnectorPolicy(allow_write_operations=True)
except ValueError:
    pass
else:
    raise AssertionError("Unsafe policy was accepted")

print("PASS: GCP Part 5.4 offline fake-client tests.")
print("Compute Engine inventory: PASS")
print("VPC firewall public-ingress detection: PASS")
print("Cloud Storage IAM/PAP/UBLA checks: PASS")
print("Project-level IAM public-principal checks: PASS")
print("Part 5.1 registry/orchestrator compatibility: PASS")
print("Write-operation guard: PASS")
print("No real GCP project contacted; no cloud changes performed.")
