from spidy_cloud_connector_architecture import (
    ConnectorPolicy, create_mock_registry, SpidyCloudConnectorArchitecture,
    normalize_provider, normalize_remediation_target
)

assert normalize_provider("Amazon Web Services") == "AWS"
assert normalize_provider("Microsoft Azure") == "AZURE"
assert normalize_provider("Google Cloud") == "GCP"

policy = ConnectorPolicy()
assert policy.dry_run and not policy.allow_write_operations

registry = create_mock_registry()
assert registry.providers() == ["AWS", "AZURE", "GCP"]
spidy = SpidyCloudConnectorArchitecture(registry, policy)

for provider in registry.providers():
    assert spidy.health_check(provider)["connected"]
    assert len(spidy.inventory(provider)) == 1
    assert len(spidy.findings(provider)) == 1

resource_id = spidy.inventory("AWS")[0]["resource_id"]
assert spidy.resource("AWS", resource_id) is not None

try:
    registry.get("AWS").execute_remediation({"action": "change"})
except PermissionError:
    pass
else:
    raise AssertionError("Write action was not blocked")

try:
    ConnectorPolicy(allow_write_operations=True)
except ValueError:
    pass
else:
    raise AssertionError("Unsafe policy was accepted")

assert spidy.verify_audit()
assert normalize_remediation_target({"provider":"GCP","resource_id":"projects/demo"})["provider"] == "GCP"

print("PASS: Part 5.1 architecture checks.")
print("AWS, Azure, GCP mock adapters: PASS")
print("Normalized inventory and findings: PASS")
print("Read-only/write-operation guard: PASS")
print("Audit chain: PASS")
print("Cloud changes performed: False")
