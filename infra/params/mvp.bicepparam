// Declarative Bicep parameters for the blueboard MVP / pilot profile.
// Usage:
//   az deployment group what-if -g rg-blueboard-pilot -f infra/main.bicep -p infra/params/mvp.bicepparam
//   az deployment group create  -g rg-blueboard-pilot -f infra/main.bicep -p infra/params/mvp.bicepparam
//
// Prerequisites:
//   1. Create the Entra app registration once with ./infra/entra-app.sh (outputs BOARD_API_CLIENT_ID).
//   2. Copy a starter policy to policy.json (git-ignored) and validate with `blueboard policy-check policy.json`.
//   3. Export BOARD_API_CLIENT_ID and BOARD_API_AUDIENCE (or replace the placeholders below).

using '../main.bicep'

param location = 'australiaeast' // or 'australiasoutheast'
param namePrefix = 'blueboard'
param profile = 'mvp'

param boardApiClientId = readEnvironmentVariable('BOARD_API_CLIENT_ID')
param boardApiAudience = readEnvironmentVariable('BOARD_API_AUDIENCE', 'api://blueboard-pilot')

// Reads your local policy.json at deployment compile time (marked @secure() in main.bicep).
param policyJson = loadTextContent('../../policy.json')

// Safe defaults: dry-run broker, incident ingest on, 15-minute idle sign-out.
param brokerExecute = false
param ingestEnabled = true
param sessionIdleMinutes = 15
param dbRuntimeRole = true
param alertsEnabled = true
