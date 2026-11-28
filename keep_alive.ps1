[CmdletBinding()]
param(
    # URL complète du portail, avec la clé si elle est requise.
    # Peut aussi être fournie via $env:PORTAL_URL.
    [string]$Url = $env:PORTAL_URL,
    [ValidateRange(1, 1440)][int]$IntervalMinutes = 5,
    [ValidateRange(5, 120)][int]$TimeoutSeconds = 20,
    [string]$TaskName = "CameraWebKeepAlive",
    [switch]$InstallTask,
    [switch]$UninstallTask
)

$ErrorActionPreference = "Stop"

$scriptPath = $PSCommandPath
$logPath = Join-Path -Path (Split-Path -Parent $scriptPath) -ChildPath "keep-alive.log"

function Write-KeepAliveLog {
    param([string]$Message)
    $line = "{0} | {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

function Get-PortalStatus {
    param([string]$Target)

    try {
        $response = Invoke-WebRequest -Uri $Target -Method Get -TimeoutSec $TimeoutSeconds -UseBasicParsing -ErrorAction Stop
        return [int]$response.StatusCode
    } catch [System.Net.WebException] {
        if ($null -ne $_.Exception.Response) {
            return [int]$_.Exception.Response.StatusCode
        }
        throw
    }
}

if ($UninstallTask) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-KeepAliveLog "Tache planifiee supprimee"
    Write-Host "Tâche planifiée '$TaskName' supprimée."
    return
}

if ($InstallTask) {
    if ([string]::IsNullOrWhiteSpace($Url)) {
        throw "Fournissez -Url ou définissez PORTAL_URL avant d'installer la tâche."
    }

    $powershell = Join-Path -Path $env:WINDIR -ChildPath "System32\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = '-NoProfile -NoLogo -ExecutionPolicy Bypass -File "{0}" -Url "{1}" -IntervalMinutes {2}' -f $scriptPath, $Url, $IntervalMinutes

    $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1)
    $trigger.RepetitionInterval = New-TimeSpan -Minutes $IntervalMinutes
    $trigger.RepetitionDuration = New-TimeSpan -Days 3650
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force -Description "Maintien en eveil du portail camera-web (aucun secret dans le depot)" | Out-Null

    Write-KeepAliveLog "Tache planifiee installee toutes les $IntervalMinutes minutes"
    Write-Host "Tâche planifiée '$TaskName' installée : ping toutes les $IntervalMinutes minutes."
    Write-Host "Le journal local est : $logPath"
    return
}

if ([string]::IsNullOrWhiteSpace($Url)) {
    throw "Fournissez -Url 'https://...' ou définissez `$env:PORTAL_URL."
}

$uri = [Uri]$Url
if ($uri.Scheme -notin @("http", "https")) {
    throw "L'URL doit utiliser http ou https."
}

$status = Get-PortalStatus -Target $Url

if (($status -ge 200 -and $status -lt 400) -or $status -eq 403) {
    Write-KeepAliveLog "OK statut=$status"
    Write-Host "Portail joignable (statut $status)."
} else {
    Write-KeepAliveLog "ECHEC statut=$status"
    Write-Host "Le portail a répondu avec le statut $status."
    exit 1
}
