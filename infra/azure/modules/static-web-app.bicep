// Customer portal (SSL-Certificate repo, React/Vite static build) on Azure
// Static Web Apps, Free plan: HTTPS, global edge, a preview environment per
// pull request. Content is uploaded by that repo's GitHub Actions workflow
// with the app's deployment token (not linked to the repo here, so no
// GitHub credentials pass through Azure).
//
// Static Web Apps has a short list of resource regions; the content itself
// is served worldwide, so the region only holds the app's settings.
//
//   az deployment group create -g rg-cv360-app-dev \
//     -f infra/azure/modules/static-web-app.bicep -p env=dev
param env string
@allowed(['eastasia', 'eastus2', 'westus2', 'centralus', 'westeurope'])
param location string = 'eastasia'
@allowed(['Free', 'Standard'])
param sku string = 'Free'

resource portal 'Microsoft.Web/staticSites@2023-12-01' = {
  name: 'swa-cv360-${env}'
  location: location
  sku: { name: sku, tier: sku }
  tags: { app: 'cv360', env: env, component: 'portal' }
  properties: {
    // Deployed from GitHub Actions with the deployment token.
    provider: 'None'
    stagingEnvironmentPolicy: 'Enabled'
    allowConfigFileUpdates: true
  }
}

output defaultHostname string = portal.properties.defaultHostname
output name string = portal.name
