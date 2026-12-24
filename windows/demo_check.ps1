<#
.SYNOPSIS
    Kiem tra ket noi Client-to-Site VPN tu may Windows Client (Before & After Demo).
.EXAMPLE
    .\demo_check.ps1
    .\demo_check.ps1 -CertCheck .\client1.ovpn
#>
param(
    [string]$TargetIp = "10.10.20.10",
    [int]$TargetPort = 8080,
    [string]$CertCheck = ""
)

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  TECHCORP CLIENT-TO-SITE VPN — WINDOWS VERIFICATION TOOL" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# 1. Kiem tra card mang ao OpenVPN / Wintun (10.8.0.x)
Write-Host "`n[1/4] Kiem tra giao dien VPN (10.8.0.x)..." -ForegroundColor Yellow
$vpnAdapters = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like "10.8.*" }

if ($vpnAdapters) {
    foreach ($a in $vpnAdapters) {
        Write-Host "  [CONNECTED] Interface: $($a.InterfaceAlias) | VPN IP: $($a.IPAddress)/$($a.PrefixLength)" -ForegroundColor Green
    }
} else {
    Write-Host "  [DISCONNECTED] Chua co ket noi OpenVPN (khong thay IP 10.8.0.x)." -ForegroundColor Red
}

# 2. Kiem tra bang dinh tuyen Windows toi mang noi bo 10.10.20.0/24
Write-Host "`n[2/4] Kiem tra bang dinh tuyen (Routing Table) toi 10.10.20.0/24..." -ForegroundColor Yellow
$routes = Get-NetRoute -DestinationPrefix "10.10.20.0/24" -ErrorAction SilentlyContinue
if ($routes) {
    foreach ($r in $routes) {
        Write-Host "  [ROUTE OK] Prefix: $($r.DestinationPrefix) -> NextHop: $($r.NextHop) (Interface: $($r.InterfaceAlias))" -ForegroundColor Green
    }
} else {
    Write-Host "  [NO ROUTE] Chua co route toi mang noi bo 10.10.20.0/24." -ForegroundColor DarkYellow
}

# 3. Ping thu toi Internal Site Server
Write-Host "`n[3/4] Ping toi Internal Site Server ($TargetIp)..." -ForegroundColor Yellow
$pingOk = Test-Connection -ComputerName $TargetIp -Count 2 -Quiet -ErrorAction SilentlyContinue
if ($pingOk) {
    Write-Host "  [PING OK] May chu noi bo $TargetIp phan hoi binh thuong!" -ForegroundColor Green
} else {
    Write-Host "  [BLOCKED / TIMEOUT] Khong the ping toi $TargetIp (Mang noi bo duoc bao ve)." -ForegroundColor Red
}

# 4. Goi HTTP API noi bo (/api/secret)
$url = "http://${TargetIp}:${TargetPort}/api/secret"
Write-Host "`n[4/4] Truy cap API noi bo ($url)..." -ForegroundColor Yellow
try {
    $resp = Invoke-RestMethod -Uri $url -TimeoutSec 3 -ErrorAction Stop
    Write-Host "  [ACCESS GRANTED] Truy cap thanh cong he thong noi bo!" -ForegroundColor Green
    $resp | Format-List | Out-String | Write-Host -ForegroundColor White
} catch {
    Write-Host "  [ACCESS DENIED / UNREACHABLE] Khong the ket noi $url khi chua bat VPN." -ForegroundColor Red
}

# Tuy chon: Kiem tra thong tin chung chi ben trong file .ovpn
if ($CertCheck -ne "") {
    Write-Host "`n[BONUS] Kiem tra chung chi trong file '$CertCheck'..." -ForegroundColor Yellow
    if (Test-Path $CertCheck) {
        $raw = Get-Content -Raw -Path $CertCheck
        if ($raw -match "(?s)<cert>\s*(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)\s*</cert>") {
            $tmpPem = [System.IO.Path]::GetTempFileName()
            Set-Content -Path $tmpPem -Value $Matches[1] -Encoding Ascii
            $openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
            if (Test-Path $openssl) {
                & $openssl x509 -in $tmpPem -noout -subject -issuer -dates
            } else {
                Write-Host "  Tim thay block <cert> hop le trong $CertCheck." -ForegroundColor Green
            }
            Remove-Item $tmpPem -Force -ErrorAction SilentlyContinue
        } else {
            Write-Host "  Khong tim thay block <cert> trong $CertCheck." -ForegroundColor Red
        }
    } else {
        Write-Host "  Khong tim thay file: $CertCheck" -ForegroundColor Red
    }
}

Write-Host "==================================================================" -ForegroundColor Cyan
