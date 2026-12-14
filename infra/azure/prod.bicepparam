// Production environment, in the CertVision360-DEV
// subscription under rg-cv360-*-prod. The API image comes from API_IMAGE (by digest):
//   API_IMAGE=acrcv360dev.azurecr.io/saas-job-api@sha256:... \
//     az deployment sub create -l australiaeast -f infra/azure/main.bicep -p infra/azure/prod.bicepparam
using 'main.bicep'

param env = 'prod'
param location = 'australiaeast'
param apiImage = readEnvironmentVariable('API_IMAGE', '')

// Own address space (dev is 10.40.0.0/16). snet-gateway holds gw_prod_1 (.4)
// and its scan targets.
param networkOctet = 41
param workloadSubnetName = 'snet-gateway'

// One registry for both environments: the API image and the signed plugins.
param acrName = 'acrcv360dev'
param acrResourceGroup = 'rg-cv360-app-dev'
param appKeyVaultName = 'kv-cv360-prod'

// Burstable Flexible Server capacity is unavailable in australiaeast (see
// dev.bicepparam): PostgreSQL on a VM, nightly backups to its storage account.
param postgresHosting = 'vm'
param postgresVmSize = 'Standard_B2ats_v2'
param postgresVmSshPublicKey = readEnvironmentVariable('PG_VM_SSH_PUBLIC_KEY', '')

param postgresAdminPassword = az.getSecret(
  '5b69e8d9-2842-44ff-99eb-55eb9836576d', 'rg-cv360-security-prod', 'kv-cv360-prod', 'postgres-admin-password')
param postgresAppPassword = az.getSecret(
  '5b69e8d9-2842-44ff-99eb-55eb9836576d', 'rg-cv360-security-prod', 'kv-cv360-prod', 'postgres-app-password')
