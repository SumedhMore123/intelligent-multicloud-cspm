Spidy Part 5.3 - Azure Read-only Connector

Upload this ZIP when the notebook asks for:
Spidy_Part5_3_Azure_Connector.zip

Contents:
- spidy_azure_connector.py
- README.txt

Optional live Azure dependencies (install in Colab):
!pip -q install azure-identity azure-mgmt-resource

The connector uses Azure DefaultAzureCredential and requires an identity with read-only permissions (for example, Reader at the intended scope).
It does not perform cloud changes.

Import:
from spidy_azure_connector import AzureReadOnlyConnector

For a live test, configure AZURE_SUBSCRIPTION_ID and an Azure credential before calling connector.connect(). Do not paste secrets into notebook cells.
