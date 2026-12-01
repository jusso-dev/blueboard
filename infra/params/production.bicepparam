// Declarative Bicep parameters for the blueboard Production profile.
// Deploys VNet integration, NSGs, NAT Gateway, Private Endpoints (PostgreSQL, Key Vault, Storage),
// Zone-Redundant PostgreSQL HA, Key Vault RBAC, TLS 1.3 minimum, and Sentinel BlueboardAudit_CL export.
//
// Usage:
//   az deployment group what-if -g rg-blueboard-prod -f infra/main.bicep -p infra/params/production.bicepparam
//   az deployment group create  -g rg-blueboard-prod -f infra/main.bicep -p infra/params/production.bicepparam
//
// Prerequisites:
//   1. Create the Entra app registration and security groups once (./infra/entra-app.sh && ./infra/entra-groups.sh).
//   2. Populate protected_users, protected_devices, protected_apps and protected_indicators in policy.json.
//   3. Export BOARD_API_CLIENT_ID, BOARD_API_AUDIENCE, and (optionally) SENTINEL_WORKSPACE_RESOURCE_ID.

using '../main.bicep'

param location = 'australiaeast' // recommended: availability zones for zone-redundant Postgres HA
param namePrefix = 'blueboard'
param profile = 'production'

param boardApiClientId = readEnvironmentVariable('BOARD_API_CLIENT_ID')
param boardApiAudience = readEnvironmentVariable('BOARD_API_AUDIENCE', 'api://blueboard-prod')
param sentinelWorkspaceResourceId = readEnvironmentVariable('SENTINEL_WORKSPACE_RESOURCE_ID', '')

// Reads your reviewed policy.json at deployment compile time (stored in Azure Key Vault in production).
param policyJson = loadTextContent('../../policy.json')

// Start in dry-run (brokerExecute = false) until your staged pilot exit criteria are met.
param brokerExecute = false
param ingestEnabled = true
param tlsMinVersion = '1.3'
param sessionIdleMinutes = 15
param inactiveDisableDays = 90
param dbRuntimeRole = true
param alertsEnabled = true

// Optional edge WAF: set frontDoor = true and start in Detection mode for 1 week before switching to Prevention.
param frontDoor = false
param wafMode = 'Detection'
param allowedCountries = ['AU', 'NZ']
