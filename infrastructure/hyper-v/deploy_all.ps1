<#
.SYNOPSIS
    Phase 2-3 Hyper-V Preparation Script for SOC Lab
.DESCRIPTION
    Stages only the initial Hyper-V infrastructure setup:
    1. Phase 2: Create 3 Virtual Switches (soc-vsw-mgmt, soc-vsw-attack, soc-vsw-victim) & Host IP (10.77.10.10)
    2. Phase 3: Provision 4 Gen-2 VMs (soc-gateway, soc-victim, soc-sensor, soc-attacker)
    Stops at the Phase 4 manual runtime boundary. Connectivity, Phase 5 gateway
    routing and Phase 6 default-deny firewall evidence must be collected before
    the separate manual Phase 7 mirroring entry point. This script cannot prove
    those prerequisites, boot saved guests, or complete the infrastructure gates.
    DryRun and WhatIf show the design only, without querying or changing the host.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\infrastructure\hyper-v\deploy_all.ps1
    powershell.exe -ExecutionPolicy Bypass -File .\infrastructure\hyper-v\deploy_all.ps1 -DryRun
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$StartVMs = $false,
    [switch]$DryRun = $false,
    [string]$VmRootPath = "C:\SOC-Lab\vm",
    [string]$IsoRootPath = "C:\SOC-Lab\iso"
)

$ErrorActionPreference = "Stop"

Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host " SOC Detection & Monitoring Lab - Hyper-V Phase 2-3 Preparation" -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan

# Dry Run / WhatIf Preview Mode
if ($DryRun -or $WhatIfPreference) {
    Write-Host "`n[DESIGN PREVIEW ONLY] No runtime facts or gate PASS are established:" -ForegroundColor Yellow
    
    $plan = [ordered]@{
        Scope = 'design_preview_only'
        OverallResult = 'BLOCKED'
        PacketVisibility = 'NOT VERIFIED'
        ExecutionOrder = @('Phase 2 switches', 'Phase 3 VMs', 'STOP: manual Phase 4 connectivity', 'Phase 5 routing', 'Phase 6 default-deny firewall', 'Phase 7 mirroring', 'Phase 8 sensor tcpdump')
        Switches = @(
            [PSCustomObject]@{ Name = "soc-vsw-mgmt";   Type = "Internal"; CIDR = "10.77.10.0/24"; HostIP = "10.77.10.10/24" }
            [PSCustomObject]@{ Name = "soc-vsw-attack"; Type = "Private";  CIDR = "10.77.20.0/24"; HostIP = "None (Isolated)" }
            [PSCustomObject]@{ Name = "soc-vsw-victim"; Type = "Private";  CIDR = "10.77.30.0/24"; HostIP = "None (Isolated)" }
        )
        VirtualMachines = @(
            [PSCustomObject]@{
                VMName = "soc-gateway"; OS = "Ubuntu 22.04 LTS"; Gen = 2; vCPU = 1; RAM_MB = 1024; VHDX_GB = 16
                NICs = "nic-mgmt, nic-attack, nic-victim"
            }
            [PSCustomObject]@{
                VMName = "soc-victim"; OS = "Ubuntu 22.04 + OWASP Shop"; Gen = 2; vCPU = 2; RAM_MB = 4096; VHDX_GB = 30
                NICs = "nic-victim (Mirror: Source)"
            }
            [PSCustomObject]@{
                VMName = "soc-sensor"; OS = "Ubuntu 22.04 + Suricata 8"; Gen = 2; vCPU = 4; RAM_MB = 8192; VHDX_GB = 80
                NICs = "nic-mgmt, nic-monitor (NO IP, Mirror: Destination)"
            }
            [PSCustomObject]@{
                VMName = "soc-attacker"; OS = "Kali Linux 2026.2"; Gen = 2; vCPU = 2; RAM_MB = 4096; VHDX_GB = 40
                NICs = "nic-attack"
            }
        )
        PortMirroring = @{
            Source      = "soc-victim (nic-victim)"
            Destination = "soc-sensor (nic-monitor)"
            Switch      = "soc-vsw-victim"
        }
        HostRoute = @{
            Destination = "10.77.30.0/24"
            NextHop     = "10.77.10.1 (soc-gateway)"
            Interface   = "vEthernet (soc-vsw-mgmt)"
        }
        RollbackTargets = @{
            VMs         = @("soc-gateway", "soc-victim", "soc-sensor", "soc-attacker")
            Switches    = @("soc-vsw-victim", "soc-vsw-attack", "soc-vsw-mgmt")
            Storage     = "$VmRootPath"
        }
    }

    Write-Host "`n1. Target Virtual Switches:" -ForegroundColor Cyan
    $plan.Switches | Format-Table -AutoSize | Out-Host
    
    Write-Host "2. Target Virtual Machines (Gen 2):" -ForegroundColor Cyan
    $plan.VirtualMachines | Select-Object VMName, OS, Gen, vCPU, RAM_MB, VHDX_GB | Format-Table -AutoSize | Out-Host
    
    Write-Host "3. Deferred Phase 7 Port Mirroring (after manual Phases 4-6):" -ForegroundColor Cyan
    Write-Host "   Source:      $($plan.PortMirroring.Source)" -ForegroundColor White
    Write-Host "   Destination: $($plan.PortMirroring.Destination)" -ForegroundColor White
    Write-Host "   Switch:      $($plan.PortMirroring.Switch)" -ForegroundColor White

    Write-Host "`n4. Deferred Phase 5 Host Return Route (not gateway routing proof):" -ForegroundColor Cyan
    Write-Host "   Route: $($plan.HostRoute.Destination) via $($plan.HostRoute.NextHop) on '$($plan.HostRoute.Interface)'" -ForegroundColor White

    Write-Host "`n5. Expected Rollback Objects:" -ForegroundColor Cyan
    Write-Host "   VMs:      $($plan.RollbackTargets.VMs -join ', ')" -ForegroundColor White
    Write-Host "   Switches: $($plan.RollbackTargets.Switches -join ', ')" -ForegroundColor White

    Write-Host "`n[BLOCKED] Preview ends at the manual Phase 4-6 runtime validation boundary. No system state was modified." -ForegroundColor Yellow
    return $plan
}

$result = [ordered]@{
    Scope = 'phase2_3_preparation_only'
    Phase2ConfigurationResult = 'BLOCKED'
    Phase3ConfigurationResult = 'BLOCKED'
    GuestRuntimeVerification = 'NOT VERIFIED'
    OverallResult = 'BLOCKED'
    PacketVisibility = 'NOT VERIFIED'
    BlockedPhase = 4
    Notes = @('Manual Phase 4 connectivity, Phase 5 gateway routing and Phase 6 default-deny firewall evidence are required before Phase 7 mirroring. No downstream script or guest boot is run here.')
}

# Compatibility parameter retained, but it cannot cross the manual boundary or
# resume Saved guests. Refuse before staging anything when boot was requested.
if ($StartVMs) {
    $result.Notes += '-StartVMs is blocked. Plan guest recovery/boot separately after preserving Saved-state recovery copies; then validate manual Phases 4-6.'
    return $result
}

# 0. Check Administrator Privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $result.BlockedPhase = 2
    $result.Notes += 'Administrator context is unavailable; no configuration was attempted. This script does not elevate itself.'
    return $result
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ------------------------------------------------------------------
# Step 1: Create Virtual Switches & Host Management IP
# ------------------------------------------------------------------
Write-Host "`n[Phase 2] Executing 01_create_vswitches.ps1..." -ForegroundColor Green
$vswitchScript = Join-Path $scriptDir "01_create_vswitches.ps1"
if (Test-Path $vswitchScript) {
    try { $switchReport = @(& $vswitchScript) } catch {
        $result.BlockedPhase = 2
        $result.Notes += "Phase 2 script failed; Phase 3 was not attempted: $($_.Exception.Message)"
        return $result
    }
    if ($switchReport.Count -eq 1 -and $switchReport[0].ConfigurationResult -in @('PASS', 'FAIL', 'BLOCKED')) {
        $result.Phase2ConfigurationResult = $switchReport[0].ConfigurationResult
    }
    if ($switchReport.Count -ne 1 -or $switchReport[0].ConfigurationResult -ne 'PASS') {
        $result.BlockedPhase = 2
        $result.Notes += 'Phase 2 configuration was not verified PASS; Phase 3 was not attempted.'
        return $result
    }
} else {
    $result.BlockedPhase = 2
    $result.Notes += "Script not found: $vswitchScript"
    return $result
}

# ------------------------------------------------------------------
# Step 2: Provision Virtual Machines (Gen 2)
# ------------------------------------------------------------------
Write-Host "`n[Phase 3] Executing 03_provision_vms.ps1..." -ForegroundColor Green
$vmScript = Join-Path $scriptDir "03_provision_vms.ps1"
if (Test-Path $vmScript) {
    try { $vmReport = @(& $vmScript -VmRootPath $VmRootPath -IsoRootPath $IsoRootPath) } catch {
        $result.BlockedPhase = 3
        $result.Notes += "Phase 3 script failed; configuration NOT VERIFIED: $($_.Exception.Message)"
        return $result
    }
    if ($vmReport.Count -eq 1 -and $vmReport[0].ConfigurationResult -in @('PASS', 'FAIL', 'BLOCKED')) {
        $result.Phase3ConfigurationResult = $vmReport[0].ConfigurationResult
    }
    if ($vmReport.Count -ne 1 -or $vmReport[0].ConfigurationResult -ne 'PASS') {
        $result.BlockedPhase = 3
        $result.Notes += 'Phase 3 configuration was not verified PASS; manual runtime validation remains blocked.'
        return $result
    }
} else {
    $result.BlockedPhase = 3
    $result.Notes += "Script not found: $vmScript"
    return $result
}

# ------------------------------------------------------------------
# Manual runtime boundary: do not call Phase 5/7 scripts or boot guests here.
# Provisioner completion is not guest installation or connectivity evidence.
# ------------------------------------------------------------------
$result.Notes += 'Phase 3 provisioning script returned. Guest OS, interfaces and service state remain NOT VERIFIED.'
Write-Host "`n[BLOCKED] Stopped before manual Phase 4-6 runtime validation. Infrastructure gates remain unverified." -ForegroundColor Yellow
return $result
