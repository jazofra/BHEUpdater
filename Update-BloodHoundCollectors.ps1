[CmdletBinding()]
param(
    [uri] $BloodHoundUrl = $env:BHE_URL,

    [string] $TokenId = $env:BHE_TOKEN_ID,

    [string] $TokenKey = $env:BHE_TOKEN_KEY,

    [ValidateSet('SharpHound', 'AzureHound')]
    [string[]] $Collectors = @('SharpHound', 'AzureHound'),

    [string] $SharpHoundPath,

    [string] $AzureHoundPath,

    [string] $SharpHoundServiceName = 'SHDelegator',

    [string] $AzureHoundServiceName = 'AzureHound',

    [string] $WorkingDirectory = (Join-Path $env:ProgramData 'BloodHoundCollectorUpdater'),

    [ValidateRange(5, 600)]
    [int] $ServiceTimeoutSec = 90,

    [ValidateRange(1, 20)]
    [int] $BackupRetentionCount = 2,

    [string] $ResultPath,

    [string] $LogDirectory,

    [ValidateRange(1, 3650)]
    [int] $LogRetentionDays = 30,

    [switch] $NoLog,

    [switch] $CheckOnly,

    [switch] $Force
)

$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'BloodHoundCollectorUpdater.psm1') -Force

# Logging is set up first so that configuration errors (for example missing
# BHE_* variables in a scheduled task) are recorded too. A logging problem
# never stops the update.
if (-not $NoLog) {
    if ([string]::IsNullOrWhiteSpace($LogDirectory)) {
        $LogDirectory = Join-Path $WorkingDirectory 'logs'
    }
    try {
        $logFile = Join-Path $LogDirectory (
            'Updater-{0}-{1}.log' -f [DateTime]::Now.ToString('yyyyMMdd-HHmmss'), $PID
        )
        Set-BhLogFile -Path $logFile

        $cutoff = [DateTime]::Now.AddDays(-$LogRetentionDays)
        Get-ChildItem -LiteralPath $LogDirectory -Filter 'Updater-*.log' -File |
            Where-Object { $_.LastWriteTime -lt $cutoff } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    catch {
        Write-Warning "File logging is disabled: $($_.Exception.Message)"
        Set-BhLogFile -Path $null
    }
}

$identity = if ($env:OS -eq 'Windows_NT') {
    [Security.Principal.WindowsIdentity]::GetCurrent().Name
}
else {
    [Environment]::UserName
}
Write-BhLog ('Updater started on {0} as {1} (PowerShell {2}, PID {3}).' -f
    $env:COMPUTERNAME, $identity, $PSVersionTable.PSVersion, $PID)

$exitCode = 0
try {
    if ($null -eq $BloodHoundUrl) {
        throw 'BloodHoundUrl is required. Pass -BloodHoundUrl or set BHE_URL.'
    }
    if ([string]::IsNullOrWhiteSpace($TokenId)) {
        throw 'TokenId is required. Pass -TokenId or set BHE_TOKEN_ID.'
    }
    if ([string]::IsNullOrWhiteSpace($TokenKey)) {
        throw 'TokenKey is required. Pass -TokenKey or set BHE_TOKEN_KEY.'
    }

    $parameters = @{
        BloodHoundUrl         = $BloodHoundUrl
        TokenId               = $TokenId
        TokenKey              = $TokenKey
        Collectors            = $Collectors
        SharpHoundServiceName = $SharpHoundServiceName
        AzureHoundServiceName = $AzureHoundServiceName
        WorkingDirectory      = $WorkingDirectory
        ServiceTimeoutSec     = $ServiceTimeoutSec
        BackupRetentionCount  = $BackupRetentionCount
        CheckOnly             = $CheckOnly
        Force                 = $Force
    }
    if (-not [string]::IsNullOrWhiteSpace($SharpHoundPath)) {
        $parameters.SharpHoundPath = $SharpHoundPath
    }
    if (-not [string]::IsNullOrWhiteSpace($AzureHoundPath)) {
        $parameters.AzureHoundPath = $AzureHoundPath
    }

    $results = @(Invoke-BloodHoundCollectorUpdate @parameters)

    if (-not [string]::IsNullOrWhiteSpace($ResultPath)) {
        $resultDirectory = Split-Path -Parent $ResultPath
        if (-not [string]::IsNullOrWhiteSpace($resultDirectory)) {
            $null = New-Item -ItemType Directory -Path $resultDirectory -Force
        }
        $results | ConvertTo-Json -Depth 5 |
            Set-Content -LiteralPath $ResultPath -Encoding UTF8
        Write-BhLog "Result written to '$ResultPath'."
    }

    foreach ($result in $results) {
        $line = '{0}: {1} (installed {2}, available {3})' -f
            $result.Collector, $result.Action, $result.InstalledVersion, $result.AvailableVersion
        if ($result.Action -eq 'Failed') {
            Write-BhLog -Level Error "$line - $($result.Error)"
        }
        else {
            Write-BhLog $line
        }
    }

    $results

    $failed = @($results | Where-Object { $_.Action -eq 'Failed' })
    if ($failed.Count -gt 0) {
        $summary = ($failed | ForEach-Object {
            "$($_.Collector): $($_.Error)"
        }) -join '; '
        throw "One or more collector updates failed. $summary"
    }
}
catch {
    $exitCode = 1
    Write-BhLog -Level Error "Updater failed: $($_.Exception.Message)"
    throw
}
finally {
    Write-BhLog ('Updater finished with exit code {0}.' -f $exitCode)
    Set-BhLogFile -Path $null
}
