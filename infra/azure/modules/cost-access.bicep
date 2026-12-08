// Running cost page (GET /admin/v1/costs): the API identity reads what the
// subscription costs (Cost Management Reader) and which resources exist and
// whether VMs are on (Reader). Both are read-only, on this subscription.
targetScope = 'subscription'

param apiPrincipalId string

var roles = [
  '72fafb9e-0641-4937-9268-a91bfd8191a3' // Cost Management Reader (built-in)
  'acdd72a7-3385-48ef-bd42-f606fba81ae7' // Reader (built-in)
]

resource access 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for role in roles: {
  name: guid(subscription().id, apiPrincipalId, role)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role)
    principalId: apiPrincipalId
    principalType: 'ServicePrincipal'
  }
}]
