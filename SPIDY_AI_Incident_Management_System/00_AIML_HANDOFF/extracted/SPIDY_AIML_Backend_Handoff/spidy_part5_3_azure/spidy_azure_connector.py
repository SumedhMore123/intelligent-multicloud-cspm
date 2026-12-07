"""
Spidy Part 5.3 - Azure read-only connector.

This connector is deliberately read-only. It can authenticate using Azure
DefaultAzureCredential and enumerate Azure Resource Manager resources.
It never creates, updates, deletes, restarts, or changes cloud resources.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Iterable, List, Optional


class AzureReadOnlyConnector:
    """Read-only Azure Resource Manager connector.

    Parameters
    ----------
    credential:
        Optional Azure credential object. If omitted, DefaultAzureCredential
        is created when connect() is called.
    subscription_id:
        Optional subscription ID. If omitted, AZURE_SUBSCRIPTION_ID is used.
    """

    def __init__(
        self,
        credential: Any = None,
        subscription_id: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        self.credential = credential
        self.subscription_id = subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID")
        self._resource_client = None
        self._subscription_client = None
        self._connected = False

    def connect(self) -> "AzureReadOnlyConnector":
        """Initialize Azure SDK clients using the configured identity."""
        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.resource import ResourceManagementClient
            from azure.mgmt.resource.subscriptions import SubscriptionClient
        except ImportError as exc:
            raise ImportError(
                "Azure SDK dependencies are missing. Run: "
                "!pip -q install azure-identity azure-mgmt-resource"
            ) from exc

        if self.credential is None:
            self.credential = DefaultAzureCredential(
                exclude_interactive_browser_credential=True
            )

        self._subscription_client = SubscriptionClient(self.credential)

        if not self.subscription_id:
            subscriptions = list(self._subscription_client.subscriptions.list())
            enabled = [
                item for item in subscriptions
                if str(getattr(item, "state", "")).lower().endswith("enabled")
            ]
            chosen = enabled[0] if enabled else (subscriptions[0] if subscriptions else None)
            if chosen is None:
                raise RuntimeError(
                    "No Azure subscriptions were returned for this identity. "
                    "Set AZURE_SUBSCRIPTION_ID or grant read access."
                )
            self.subscription_id = chosen.subscription_id

        self._resource_client = ResourceManagementClient(
            self.credential, self.subscription_id
        )
        self._connected = True
        return self

    def _require_connection(self) -> None:
        if not self._connected or self._resource_client is None:
            raise RuntimeError("Azure connector is not connected. Call connect() first.")

    def list_subscriptions(self) -> List[Dict[str, Any]]:
        """Return subscriptions visible to the current identity."""
        if self._subscription_client is None:
            self.connect()
        result = []
        for sub in self._subscription_client.subscriptions.list():
            result.append({
                "subscription_id": getattr(sub, "subscription_id", None),
                "display_name": getattr(sub, "display_name", None),
                "state": str(getattr(sub, "state", "")),
                "tenant_id": getattr(sub, "tenant_id", None),
            })
        return result

    def list_resources(
        self,
        resource_group: Optional[str] = None,
        filter_expression: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List resources. Optional filter uses Azure ARM filter syntax."""
        self._require_connection()
        if resource_group:
            iterator = self._resource_client.resources.list_by_resource_group(
                resource_group, filter=filter_expression
            )
        else:
            iterator = self._resource_client.resources.list(
                filter=filter_expression
            )

        resources = []
        for resource in iterator:
            resources.append(self._resource_to_dict(resource))
        return resources

    def get_resource(
        self, resource_group: str, resource_name: str, resource_type: str,
        api_version: str = "2021-04-01"
    ) -> Dict[str, Any]:
        """Read one resource using its ARM resource type and API version."""
        self._require_connection()
        resource = self._resource_client.resources.get_by_id(
            f"/subscriptions/{self.subscription_id}/resourceGroups/"
            f"{resource_group}/providers/{resource_type}/{resource_name}",
            api_version,
        )
        return self._resource_to_dict(resource)

    @staticmethod
    def _resource_to_dict(resource: Any) -> Dict[str, Any]:
        return {
            "id": getattr(resource, "id", None),
            "name": getattr(resource, "name", None),
            "type": getattr(resource, "type", None),
            "location": getattr(resource, "location", None),
            "kind": getattr(resource, "kind", None),
            "sku": getattr(getattr(resource, "sku", None), "name", None),
            "tags": getattr(resource, "tags", None) or {},
            "provisioning_state": (
                getattr(getattr(resource, "properties", None),
                        "provisioning_state", None)
            ),
        }

    def health_check(self) -> Dict[str, Any]:
        """Return connection and scope information without changing anything."""
        self._require_connection()
        return {
            "provider": "AZURE",
            "connected": True,
            "subscription_id": self.subscription_id,
            "mode": "read_only",
            "write_operations_enabled": False,
        }

    # Explicitly block accidental write operations.
    def create_resource(self, *args: Any, **kwargs: Any) -> None:
        raise PermissionError("Spidy Azure connector is read-only.")

    def update_resource(self, *args: Any, **kwargs: Any) -> None:
        raise PermissionError("Spidy Azure connector is read-only.")

    def delete_resource(self, *args: Any, **kwargs: Any) -> None:
        raise PermissionError("Spidy Azure connector is read-only.")

    def close(self) -> None:
        """Close credential resources when supported."""
        if self.credential is not None and hasattr(self.credential, "close"):
            self.credential.close()
        self._connected = False
        self._resource_client = None
        self._subscription_client = None


__all__ = ["AzureReadOnlyConnector"]
