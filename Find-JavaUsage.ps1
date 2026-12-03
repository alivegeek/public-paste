#requires -Version 5.1
<#
.SYNOPSIS
Identifies local Windows applications using a particular JDK.
.DESCRIPTION
Run in elevated 64-bit PowerShell for the best process visibility. The script
reads process modules, service registrations and scheduled task actions. It
returns PowerShell objects. It does not start Java or change the host.
.EXAMPLE
.\Find-JavaUsage.ps1 | Format-List
.EXAMPLE
.\Find-JavaUsage.ps1 -JdkRoot 'D:\Java\jdk-25' -IncludeCommandLine | Format-List
.PARAMETER IncludeCommandLine
Include raw process and startup arguments. Review locally for credentials.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$JdkRoot = 'C:\Program Files\Java\jdk-26.0.2.1',
    [switch]$IncludeCommandLine
)

$root = $JdkRoot.TrimEnd('\')
$prefix = $root + '\'
$javaHint = '(?i)(?:^|[\\/"\s])(?:javaw?|javac|jshell)(?:\.exe)?(?=["\s]|$)|\bjvm\.dll\b|\.jar\b|\b(?:JAVA_HOME|JRE_HOME)\b|\\(?:jdk|jre)[-\d.]*\\'

function Get-ConfigEvidence([string]$text) {
    if ($text.IndexOf($prefix, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return 'Configured reference to target JDK'
    }
    if ($text -match $javaHint) { return 'Java configuration lead' }
}

function Find-ServiceOwner($process) {
    $visited = @{}
    while ($null -ne $process -and !$visited.ContainsKey($process.ProcessId)) {
        $visited[$process.ProcessId] = $true
        if ($servicesByPid.ContainsKey($process.ProcessId)) {
            return ($servicesByPid[$process.ProcessId] -join ', ')
        }
        $parent = $processesByPid[$process.ParentProcessId]
        # A newer process at this PID cannot be the original parent.
        if (!$parent -or $parent.CreationDate -gt $process.CreationDate) { break }
        $process = $parent
    }
}

if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) {
    Write-Warning 'Use 64-bit PowerShell to inspect 64-bit application modules.'
}
$processesByPid = @{}
foreach ($process in (Get-CimInstance Win32_Process -ErrorAction Stop)) {
    $processesByPid[$process.ProcessId] = $process
}
$servicesByPid = @{}
$services = @()
try {
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
} catch {
    Write-Warning "Service inspection was incomplete: $_"
}
foreach ($service in $services) {
    if ($service.ProcessId -gt 0) {
        if (!$servicesByPid.ContainsKey($service.ProcessId)) { $servicesByPid[$service.ProcessId] = @() }
        $servicesByPid[$service.ProcessId] += $service.Name
    }
}

$confirmed = 0
$unreadable = 0
foreach ($live in (Get-Process)) {
    $process = $processesByPid[[uint32]$live.Id]
    if (!$process) { continue }
    $vm = $null
    try {
        $modules = $live.Modules
        if (!$modules -or !$modules.Count) { $unreadable++ }
        $vm = $modules | Where-Object ModuleName -eq 'jvm.dll' | Select-Object -First 1
    } catch {
        $unreadable++
    }
    $usesTarget = $vm -and $vm.FileName -and $vm.FileName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
    if ($usesTarget) {
        $evidence = 'Loaded target JVM'
        $confirmed++
    } elseif ($vm) {
        $evidence = 'Loaded JVM at another or unresolved path'
    } elseif ($process.Name -in 'java.exe','javaw.exe','javac.exe','jshell.exe') {
        $evidence = 'Java process; JVM path unconfirmed'
    } else {
        continue
    }
    $jar = if ($process.CommandLine -match '(?i)(?:^|\s)-jar\s+(?:"([^"]+)"|(\S+))') {
        if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
    }
    $row = [ordered]@{
        Evidence = $evidence
        Process = $process.Name
        PID = $process.ProcessId
        ParentPID = $process.ParentProcessId
        ServiceInProcessTree = Find-ServiceOwner $process
        Executable = $process.ExecutablePath
        LoadedJVM = $vm.FileName
        Jar = $jar
    }
    if ($IncludeCommandLine) { $row.CommandLine = $process.CommandLine }
    [pscustomobject]$row
}

foreach ($service in $services) {
    $evidence = Get-ConfigEvidence ([string]$service.PathName)
    if (!$evidence) { continue }
    $row = [ordered]@{
        Evidence = $evidence
        Service = $service.Name
        DisplayName = $service.DisplayName
        State = $service.State
    }
    if ($IncludeCommandLine) { $row.CommandLine = $service.PathName }
    [pscustomobject]$row
}
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    foreach ($task in $tasks) {
        foreach ($action in $task.Actions) {
            if (!$action.Execute) { continue }
            $command = "$($action.Execute) $($action.Arguments)"
            $evidence = Get-ConfigEvidence $command
            if (!$evidence) { continue }
            $row = [ordered]@{
                Evidence = $evidence
                Task = "$($task.TaskPath)$($task.TaskName)"
                State = $task.State
                Executable = $action.Execute
            }
            if ($IncludeCommandLine) { $row.CommandLine = $command }
            [pscustomobject]$row
        }
    }
} catch {
    Write-Warning "Scheduled task inspection was incomplete: $_"
}
if ($unreadable) { Write-Warning "Module lists unavailable for $unreadable processes. Elevated 64-bit PowerShell gives the best coverage." }
if (!$confirmed) { Write-Warning "No running process was confirmed using $root in this snapshot. Check jobs during their run window and inspect wrapper scripts or service settings for indirect references." }
