
from spidy_azure_connector import AzureReadOnlyConnector

# Test 1: Connector initialization
connector = AzureReadOnlyConnector(
    subscription_id="test-subscription"
)
assert connector.subscription_id == "test-subscription"

# Test 2: Read-only protection
for operation in [
    connector.create_resource,
    connector.update_resource,
    connector.delete_resource
]:
    try:
        operation()
        raise AssertionError("Unsafe write operation was not blocked.")
    except PermissionError:
        pass

# Test 3: Connection guard
try:
    connector.health_check()
    raise AssertionError("Unconnected health check should fail.")
except RuntimeError:
    pass

print("PASS: Azure connector initialization")
print("PASS: Write operations blocked")
print("PASS: Connection guard")
print("PASS: Part 5.3 offline tests completed")
