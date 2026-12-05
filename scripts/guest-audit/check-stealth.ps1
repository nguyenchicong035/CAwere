# CAwere Guest Stealth Verification Script (Windows Guest)
# Run inside Windows Guest PowerShell to verify no QEMU/KVM/Bochs/VMware strings remain.

$ErrorActionPreference = "SilentlyContinue"
$Signatures = @("QEMU", "BOCHS", "BXPC", "KVMKVMKVM", "Red Hat", "VirtIO", "SeaBIOS", "VMware", "VBOX")

function Test-Strings($Label, $Value) {
    $joined = ($Value | Out-String).Trim()
    $hit = $Signatures | Where-Object { $joined -match [regex]::Escape($_) }
    if ($hit) {
        Write-Host "[LEAK] $Label -> $joined (matched: $($hit -join ', '))" -ForegroundColor Red
    } else {
        Write-Host "[OK]   $Label -> $joined" -ForegroundColor Green
    }
}

Write-Host "=== CAwere Windows Guest Stealth Audit ===" -ForegroundColor Cyan

$cs = Get-CimInstance Win32_ComputerSystem
Test-Strings "ComputerSystem Manufacturer" $cs.Manufacturer
Test-Strings "ComputerSystem Model" $cs.Model
Write-Host "[INFO] HypervisorPresent (Win32_ComputerSystem): $($cs.HypervisorPresent)"

$bios = Get-CimInstance Win32_BIOS
Test-Strings "BIOS Manufacturer" $bios.Manufacturer
Test-Strings "BIOS Version" ($bios.SMBIOSBIOSVersion + " / " + ($bios.BIOSVersion -join " "))
Test-Strings "BIOS Serial" $bios.SerialNumber

$bb = Get-CimInstance Win32_BaseBoard
Test-Strings "BaseBoard Manufacturer" $bb.Manufacturer
Test-Strings "BaseBoard Product" $bb.Product

Get-CimInstance Win32_DiskDrive | ForEach-Object {
    Test-Strings "Disk Model" "$($_.Model) (Serial: $($_.SerialNumber))"
}

Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.MACAddress } | ForEach-Object {
    $mac = $_.MACAddress
    if ($mac -like "52:54:00*") {
        Write-Host "[LEAK] NIC MAC uses QEMU OUI 52:54:00 -> $($_.Name) ($mac)" -ForegroundColor Red
    } else {
        Test-Strings "NIC ($mac)" $_.Name
    }
}
