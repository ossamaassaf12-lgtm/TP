$defender = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"

$usbDrives = Get-CimInstance Win32_LogicalDisk |
    Where-Object { $_.DriveType -eq 2 }

foreach ($drive in $usbDrives) {
    $path = "$($drive.DeviceID)\"

    Write-Host "USB detected: $path"
    Write-Host "Starting Microsoft Defender scan..."

    Start-Process -FilePath $defender `
        -ArgumentList "-Scan -ScanType 3 -File `"$path`"" `
        -Wait

    Write-Host "Scan completed: $path"
}
