// Lets the API's managed identity issue gateway enrolment files (step 8b):
// create each customer's read-only plugin pull token (gw-<customer>, on the
// cde-plugins-pull scope map) and generate its 90-day passwords. Nothing
// else: no push, no registry or scope-map changes.
//
// Deployed in the registry's resource group (the registry is shared between
// dev and prod). The role definition has a fixed id, so dev and prod
// deployments declare the same role and each adds its own assignment.
//
// Creating the role definition needs Owner or User Access Administrator
// (Microsoft.Authorization/roleDefinitions/write); the assignment needs
// roleAssignments/write (e.g. Role Based Access Control Administrator).
param acrName string
param identityId string
param identityPrincipalId string

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = {
  name: acrName
}

resource tokenIssuer 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'cv360-acr-gateway-token-issuer')
  properties: {
    roleName: 'CV360 ACR gateway token issuer'
    description: 'Lets the CertVision360 API create per-customer read-only plugin pull tokens on its registry and generate their passwords (gateway enrolment).'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: [
          'Microsoft.ContainerRegistry/registries/read'
          'Microsoft.ContainerRegistry/registries/scopeMaps/read'
          'Microsoft.ContainerRegistry/registries/tokens/read'
          'Microsoft.ContainerRegistry/registries/tokens/write'
          'Microsoft.ContainerRegistry/registries/tokens/operationStatuses/read'
          'Microsoft.ContainerRegistry/registries/generateCredentials/action'
        ]
        notActions: []
      }
    ]
  }
}

resource assignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, identityId, tokenIssuer.id)
  scope: registry
  properties: {
    roleDefinitionId: tokenIssuer.id
    principalId: identityPrincipalId
    principalType: 'ServicePrincipal'
  }
}
