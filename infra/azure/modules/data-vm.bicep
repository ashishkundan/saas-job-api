// PostgreSQL on a small Linux VM: the dev stand-in for the managed Flexible
// Server while Burstable capacity is unavailable in australiaeast (support
// case 2611180030003992). main.bicep picks this module with
// postgresHosting = 'vm'.
//
// - Ubuntu 24.04 LTS with its own PostgreSQL 16; unattended-upgrades applies
//   security updates nightly and reboots at 18:00 UTC when one needs it.
// - No public IP. Its subnet's NSG lets only the Container Apps subnet reach
//   5432; the server accepts only TLS connections (scram-sha-256) from there.
// - Set up by a managed run command on every deployment (pg-vm-setup.sh,
//   idempotent); the admin password arrives as a protected parameter.
// - Nightly pg_dump (17:00 UTC) to a private storage account, through the
//   VM's managed identity; blobs are deleted after 14 days, local copies after 7.
// - Administration without SSH: az vm run-command invoke.
param env string
param location string
param subnetId string
param privateIp string
@description('The only network allowed to reach PostgreSQL (the Container Apps subnet).')
param allowedCidr string
param adminLogin string
@secure()
param adminPassword string
@description('SSH public key the VM requires; SSH itself is not reachable (no public IP, NSG).')
param sshPublicKey string
param vmSize string = 'Standard_B2ats_v2'

var vmName = 'vm-cv360-pg-${env}'
var backupContainer = 'pg-backups'
var storageBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-${vmName}'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: { id: subnetId }
          privateIPAllocationMethod: 'Static'
          privateIPAddress: privateIp
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        name: 'osdisk-${vmName}'
        createOption: 'FromImage'
        diskSizeGB: 32
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    osProfile: {
      computerName: vmName
      adminUsername: 'azureuser'
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: { publicKeys: [{ path: '/home/azureuser/.ssh/authorized_keys', keyData: sshPublicKey }] }
        patchSettings: { patchMode: 'ImageDefault' }
      }
    }
    networkProfile: { networkInterfaces: [{ id: nic.id }] }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

resource backups 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'stcv360pgbackup${env}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    accessTier: 'Cool'
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      virtualNetworkRules: [{ id: subnetId, action: 'Allow' }]
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: backups
  name: 'default'
}

resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: backupContainer
  properties: { publicAccess: 'None' }
}

resource retention 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = {
  parent: backups
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'delete-after-14-days'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: { blobTypes: ['blockBlob'], prefixMatch: ['${backupContainer}/'] }
            actions: { baseBlob: { delete: { daysAfterModificationGreaterThan: 14 } } }
          }
        }
      ]
    }
  }
}

resource backupWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(backups.id, vm.id, storageBlobDataContributor)
  scope: backups
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributor)
    principalId: vm.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource setup 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'cv360-pg-setup'
  location: location
  dependsOn: [container, backupWriter]
  properties: {
    // Working-tree scripts are CRLF on Windows; bash needs LF.
    source: { script: replace(loadTextContent('pg-vm-setup.sh'), '\r', '') }
    parameters: [
      { name: 'PG_ADMIN', value: adminLogin }
      { name: 'ALLOWED_CIDR', value: allowedCidr }
      { name: 'BACKUP_URL', value: '${backups.properties.primaryEndpoints.blob}${backupContainer}' }
    ]
    protectedParameters: [{ name: 'PG_ADMIN_PASSWORD', value: adminPassword }]
    asyncExecution: false
    timeoutInSeconds: 1800
    treatFailureAsDeploymentFailure: true
  }
}

output host string = privateIp
output databaseName string = 'saas'
output vmName string = vm.name
