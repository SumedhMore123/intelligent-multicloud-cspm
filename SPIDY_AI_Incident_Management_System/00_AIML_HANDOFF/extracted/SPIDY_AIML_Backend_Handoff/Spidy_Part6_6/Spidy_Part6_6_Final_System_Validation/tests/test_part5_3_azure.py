from types import SimpleNamespace as NS
from spidy_cloud_connector_architecture import (
    ConnectorPolicy, ConnectorRegistry, SpidyCloudConnectorArchitecture
)
from spidy_azure_connector import AzureReadOnlyConnector

def obj(**kwargs):
    return NS(**kwargs)

vm = obj(
    id="/subscriptions/sub-demo/resourceGroups/rg-demo/providers/Microsoft.Compute/virtualMachines/vm-demo",
    name="vm-demo", location="centralindia", tags={"env":"test"},
    hardware_profile=obj(vm_size="Standard_B2s"),
    storage_profile=obj(os_disk=obj(os_type="Linux")),
    network_profile=obj(network_interfaces=[obj(id="/subscriptions/sub-demo/resourceGroups/rg-demo/providers/Microsoft.Network/networkInterfaces/nic-demo")])
)
nsg = obj(
    id="/subscriptions/sub-demo/resourceGroups/rg-demo/providers/Microsoft.Network/networkSecurityGroups/nsg-demo",
    name="nsg-demo", location="centralindia", tags={"env":"test"},
    properties=obj(
        security_rules=[
            obj(name="allow-ssh-public", direction="Inbound", access="Allow",
                protocol="Tcp", source_address_prefix="Internet",
                source_address_prefixes=None, destination_port_range="22",
                destination_port_ranges=None, priority=100)
        ],
        default_security_rules=[]
    )
)
storage = obj(
    id="/subscriptions/sub-demo/resourceGroups/rg-demo/providers/Microsoft.Storage/storageAccounts/storagedemo",
    name="storagedemo", location="centralindia", tags={"env":"test"},
    kind="StorageV2", sku=obj(name="Standard_LRS"),
    properties=obj(
        public_network_access="Enabled",
        allow_blob_public_access=True,
        enable_https_traffic_only=False,
        minimum_tls_version="TLS1_0",
        network_rule_set=obj(default_action="Allow"),
        encryption=obj(services=obj(blob=obj(enabled=True)))
    )
)

class FakeOperations:
    def __init__(self, values):
        self.values = values
    def list_all(self):
        return list(self.values)
    def list(self):
        return list(self.values)
    def get(self, *args):
        return self.values[0]
    def get_properties(self, *args):
        return self.values[0]

class FakeProviders:
    def get(self, namespace):
        return {"namespace": namespace, "registration_state": "Registered"}

class FakeResourceClient:
    providers = FakeProviders()

clients = {
    "resource": FakeResourceClient(),
    "compute": NS(virtual_machines=FakeOperations([vm])),
    "network": NS(network_security_groups=FakeOperations([nsg])),
    "storage": NS(storage_accounts=FakeOperations([storage]))
}
def factory(service, subscription_id):
    return clients[service]

connector = AzureReadOnlyConnector(
    subscription_id="sub-demo",
    policy=ConnectorPolicy(),
    client_factory=factory
)

health = connector.connect()
assert health.connected is True
resources = connector.list_resources()
assert {r.resource_type for r in resources} == {
    "virtual_machine", "network_security_group", "storage_account"
}
findings = connector.list_findings()
titles = [f.title.lower() for f in findings]
assert any("administrative" in title or "public inbound" in title for title in titles)
assert any("public blob" in title for title in titles)
assert any("https-only" in title for title in titles)
assert any("tls" in title for title in titles)
assert any("network firewall" in title for title in titles)

vm_result = connector.get_resource(vm.id)
assert vm_result.resource_type == "virtual_machine"
nsg_result = connector.get_resource(nsg.id)
assert nsg_result.resource_type == "network_security_group"
storage_result = connector.get_resource(storage.id)
assert storage_result.resource_type == "storage_account"

registry = ConnectorRegistry()
registry.register(connector)
orchestrator = SpidyCloudConnectorArchitecture(registry, ConnectorPolicy())
assert len(orchestrator.inventory("AZURE")) == 3
assert len(orchestrator.findings("AZURE")) >= 4
assert orchestrator.verify_audit()

try:
    connector.execute_remediation({"action":"disable"})
except PermissionError:
    pass
else:
    raise AssertionError("Azure write operations were not blocked")

try:
    ConnectorPolicy(allow_write_operations=True)
except ValueError:
    pass
else:
    raise AssertionError("Unsafe policy was accepted")

print("PASS: Azure Part 5.3 offline fake-client tests.")
print("VM, NSG and Storage Account inventory: PASS")
print("Public NSG ingress and storage posture checks: PASS")
print("get_resource mapping: PASS")
print("Part 5.1 registry/orchestrator compatibility: PASS")
print("Write-operation guard: PASS")
print("No live Azure subscription contacted; no cloud changes performed.")
