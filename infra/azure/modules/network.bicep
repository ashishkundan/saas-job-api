// Virtual network: Container Apps, PostgreSQL (VNet-injected, no public
// endpoint) and private endpoints each get their own subnet. snet-pgvm holds
// the PostgreSQL VM (data-vm.bicep) when postgresHosting = 'vm'; snet-testlab
// the gateway + scan target VMs (dev: the Azure test lab, snet-testlab;
// prod: gw_prod_1 and its Windows target, snet-gateway).
param env string
param location string
@description('Second octet of the VNet: 10.<octet>.0.0/16 (dev 40, prod 41).')
param octet int = 40
@description('Subnet for the gateway VM (.4) and its scan targets.')
param workloadSubnetName string = 'snet-testlab'

var base = '10.${octet}'
var acaPrefix = '${base}.0.0/23'

// Only the Container Apps subnet may reach the PostgreSQL VM, and only on 5432.
resource pgVmNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-snet-pgvm-${env}'
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-postgres-from-container-apps'
        properties: {
          priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: acaPrefix, sourcePortRange: '*'
          destinationAddressPrefix: '*', destinationPortRange: '5432'
        }
      }
      {
        name: 'deny-other-vnet-inbound'
        properties: {
          priority: 4000, direction: 'Inbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*'
          destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
    ]
  }
}

// Test lab (certificate-discovery-engine deploy/test-lab/azure/lab): a gateway
// VM and its scan targets. Only the gateway (.4) reaches the targets; nothing
// else in the VNet reaches the lab. No public IPs; outbound to the internet
// (SaaS ingress, ACR, packages) as for the other subnets.
var testLabPrefix = '${base}.5.0/24'
var testLabGatewayIp = '${base}.5.4'
resource testLabNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${workloadSubnetName}-${env}'
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-lab-gateway-to-targets'
        properties: {
          priority: 100, direction: 'Inbound', access: 'Allow', protocol: '*'
          sourceAddressPrefix: '${testLabGatewayIp}/32', sourcePortRange: '*'
          destinationAddressPrefix: testLabPrefix, destinationPortRange: '*'
        }
      }
      {
        name: 'deny-other-vnet-inbound'
        properties: {
          priority: 4000, direction: 'Inbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*'
          destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-cv360-${env}'
  location: location
  properties: {
    addressSpace: { addressPrefixes: ['${base}.0.0/16'] }
    subnets: [
      {
        // Container Apps environment (workload profiles: /27 minimum).
        name: 'snet-aca'
        properties: {
          addressPrefix: acaPrefix
          delegations: [{ name: 'aca', properties: { serviceName: 'Microsoft.App/environments' } }]
        }
      }
      {
        name: 'snet-psql'
        properties: {
          addressPrefix: '${base}.2.0/24'
          delegations: [{ name: 'psql', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }]
        }
      }
      {
        name: 'snet-pe'
        properties: {
          addressPrefix: '${base}.3.0/24'
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
      {
        name: 'snet-pgvm'
        properties: {
          addressPrefix: '${base}.4.0/24'
          networkSecurityGroup: { id: pgVmNsg.id }
          // The VM writes its nightly backups to a storage account that only this subnet can reach.
          serviceEndpoints: [{ service: 'Microsoft.Storage' }]
        }
      }
      {
        name: workloadSubnetName
        properties: {
          addressPrefix: testLabPrefix
          networkSecurityGroup: { id: testLabNsg.id }
          // The lab VMs fetch scripts and the gateway wheel from the lab storage account.
          serviceEndpoints: [{ service: 'Microsoft.Storage' }]
        }
      }
    ]
  }
}

resource postgresZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.postgres.database.azure.com'
  location: 'global'
}

resource keyVaultZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
}

resource postgresZoneLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: postgresZone
  name: vnet.name
  location: 'global'
  properties: { virtualNetwork: { id: vnet.id }, registrationEnabled: false }
}

resource keyVaultZoneLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: keyVaultZone
  name: vnet.name
  location: 'global'
  properties: { virtualNetwork: { id: vnet.id }, registrationEnabled: false }
}

output containerAppsSubnetId string = vnet.properties.subnets[0].id
output postgresSubnetId string = vnet.properties.subnets[1].id
output privateEndpointSubnetId string = vnet.properties.subnets[2].id
output pgVmSubnetId string = vnet.properties.subnets[3].id
output testLabSubnetId string = vnet.properties.subnets[4].id
output containerAppsPrefix string = acaPrefix
// Module outputs are available only once every resource here (including the
// zone links the server and endpoint rely on) is deployed.
output postgresDnsZoneId string = postgresZone.id
output keyVaultDnsZoneId string = keyVaultZone.id
