[CmdletBinding()]
param(
    [string]$ProjectId = '<PROJECT_ID>',
    [string]$Region = '<REGION>',
    [string]$ServiceName = 'buildproof-taskmaster',
    [string]$ServiceAccount = '<SERVICE_ACCOUNT_EMAIL>',
    [string]$ImageUri = '<REGION>-docker.pkg.dev/<PROJECT_ID>/<REPOSITORY>/buildproof@sha256:<IMAGE_DIGEST>',
    [switch]$AllowUnauthenticated,
    [switch]$Execute,
    [switch]$ConfirmAccountTerms,
    [switch]$ConfirmBillingBudget,
    [switch]$ConfirmDeployment,
    [switch]$ConfirmTemporaryPublicAccess,
    [string]$ApprovalText = ''
)

$ErrorActionPreference = 'Stop'

if ($Execute) {
    $Forbidden = [ordered]@{
        schema_version = 1
        status = 'FORBIDDEN_NOT_USED'
        mode = 'EXECUTION_FORBIDDEN'
        external_actions_performed = 0
        reason = 'CLOUD_RUN_ROUTE_HARD_DISABLED_ZERO_COST_ONLY'
    }
    [Console]::Error.WriteLine(($Forbidden | ConvertTo-Json -Compress))
    exit 64
}

$PlaceholderPattern = '<[^>]+>'
$ImageDigestPattern = '^[^@\s]+@sha256:[a-f0-9]{64}$'

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$Value)

    $Hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
        return -join ($Hasher.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') })
    } finally {
        $Hasher.Dispose()
    }
}

$Inputs = @($ProjectId, $Region, $ServiceName, $ServiceAccount, $ImageUri)
$UnresolvedPlaceholders = @($Inputs | Where-Object { $_ -match $PlaceholderPattern })
$ImageDigestPinned = ($ImageUri -cmatch $ImageDigestPattern)
$PublicAccessGateSatisfied = ((-not $AllowUnauthenticated) -or $ConfirmTemporaryPublicAccess)
$ProjectResolved = ($ProjectId -notmatch $PlaceholderPattern)
$ServiceAccountResolved = ($ServiceAccount -notmatch $PlaceholderPattern)
$ImageUriResolved = ($ImageUri -notmatch $PlaceholderPattern)
$ProjectHash = if ($ProjectResolved) {
    Get-Sha256Hex ($ProjectId.Trim().ToLowerInvariant())
} else { $null }
$ProjectAlias = if ($null -ne $ProjectHash) {
    'project-sha256-' + $ProjectHash.Substring(0, 16)
} else { $null }
$ServiceAccountHash = if ($ServiceAccountResolved) {
    Get-Sha256Hex ($ServiceAccount.Trim().ToLowerInvariant())
} else { $null }
$ServiceAccountAlias = if ($null -ne $ServiceAccountHash) {
    'service-account-sha256-' + $ServiceAccountHash.Substring(0, 16)
} else { $null }
$ImageUriHash = if ($ImageUriResolved) {
    Get-Sha256Hex ($ImageUri.Trim())
} else { $null }
$ImageDigest = if ($ImageDigestPinned) {
    ($ImageUri -split '@', 2)[1]
} else { $null }
$Preflight = [ordered]@{
    schema_version = 1
    status = 'FORBIDDEN_NOT_USED'
    mode = 'HISTORICAL_PREFLIGHT_ONLY'
    external_actions_performed = 0
    gcloud_found = $false
    gcloud_resolution = 'NOT_ATTEMPTED_FORBIDDEN_NOT_USED'
    placeholders_resolved = ($UnresolvedPlaceholders.Count -eq 0)
    immutable_image_digest_pinned = $ImageDigestPinned
    authenticated_access_default = (-not $AllowUnauthenticated)
    temporary_public_access_requested = [bool]$AllowUnauthenticated
    temporary_public_access_gate_satisfied = $PublicAccessGateSatisfied
    live_gemini_enabled = $false
    ledger_backend = 'SQLITE_EPHEMERAL'
    firestore_claimed = $false
    cross_instance_resume_proven = $false
    input_privacy = 'RAW_PROJECT_IMAGE_AND_SERVICE_ACCOUNT_INPUTS_NOT_EMITTED'
    project_alias = $ProjectAlias
    project_id_sha256 = $ProjectHash
    image_uri_sha256 = $ImageUriHash
    image_digest = $ImageDigest
    service_account_alias = $ServiceAccountAlias
    service_account_sha256 = $ServiceAccountHash
    ready_to_execute = $false
    legacy_confirmation_inputs_ignored = $true
    billing_budget_gate_operational = $false
    command_shape = [ordered]@{
        executable = $null
        operation = 'FORBIDDEN_NOT_USED'
        historical_target = 'CLOUD_RUN'
        service = $ServiceName
        project = $ProjectAlias
        region = $Region
        image = if ($null -ne $ImageUriHash) { 'image-uri-sha256-' + $ImageUriHash.Substring(0, 16) } else { $null }
        image_digest = $ImageDigest
        service_account = $ServiceAccountAlias
        authenticated_access = (-not $AllowUnauthenticated)
        min_instances = 0
        max_instances = 1
        live_gemini_enabled = $false
    }
    note = 'Historical metadata only. No command is resolved, rendered or executed.'
}

$Preflight | ConvertTo-Json -Depth 4
