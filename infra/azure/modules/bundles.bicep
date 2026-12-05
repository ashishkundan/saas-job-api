// Gateway installation bundles, downloaded from the portal. Private: no
// public blobs and no account keys (Entra ID only). The API reads latest.json
// and hands a signed-in admin 15-minute user delegation links; the browser
// downloads straight from here, so the account is reachable from the Internet
// (every request still needs a valid signature or token).
// The gateway-bundle release workflow uploads new bundles (publisherPrincipalId).
param env string
param location string
@description('Principal id of the API identity (reads the index, signs download links).')
param apiPrincipalId string
@description('Principal id of the release workflow identity that uploads bundles. Empty: none yet.')
param publisherPrincipalId string = ''
param container string = 'gateway-bundles'

var storageBlobDataReader = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
var storageBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'

resource bundles 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'stcv360bundles${env}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    accessTier: 'Hot'
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    publicNetworkAccess: 'Enabled'
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: bundles
  name: 'default'
  properties: {
    // An overwritten or deleted bundle can be restored for 14 days.
    deleteRetentionPolicy: { enabled: true, days: 14 }
  }
}

resource bundleContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: container
  properties: { publicAccess: 'None' }
}

resource apiReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(bundles.id, apiPrincipalId, storageBlobDataReader)
  scope: bundles
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReader)
    principalId: apiPrincipalId
    principalType: 'ServicePrincipal'
  }
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(publisherPrincipalId)) {
  name: guid(bundles.id, publisherPrincipalId, storageBlobDataContributor)
  scope: bundleContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributor)
    principalId: publisherPrincipalId
    principalType: 'ServicePrincipal'
  }
}

output accountName string = bundles.name
output container string = container
