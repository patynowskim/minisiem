<#
.SYNOPSIS
    Generuje kontrolowane zdarzenia Windows Security Event ID 4625 (nieudane logowanie sieciowe SMB/IPC$)
    na maszynie lokalnej (127.0.0.1) w celu przetestowania potoku miniSIEM (LogCollector -> Parquet -> LogAnalyzer).

.PARAMETER Count
    Liczba nieudanych prób logowania (domyślnie 6 — powyżej progu detekcji BRUTE_FORCE >= 5).

.PARAMETER Username
    Testowa nazwa konta zapisywana w polu TargetUserName zdarzenia 4625.

.PARAMETER TargetIp
    Adres IP lokalnego interfejsu maszyny Windows (domyślnie 127.0.0.1; dla testu CROSS_HOST_ATTACK
    wspólnie z maszyną wirtualną Linux podaj adres karty Host-Only Windowsa, np. 192.168.56.1).

.PARAMETER TestHtmlLogin
    Przekazuje znacznik HTML w nazwie konta w celu sprawdzenia ochrony przed XSS (textContent) w tabeli alertów.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 6
    powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 2 -TestHtmlLogin
    powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 6 -TargetIp 192.168.56.1
#>

param(
    [ValidateRange(1, 25)]
    [int]$Count = 6,

    [string]$Username = "siem_test_user",

    [string]$TargetIp = "127.0.0.1",

    [switch]$TestHtmlLogin
)

$ParsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($TargetIp, [ref]$ParsedIp)) {
    Write-Error "[BŁĄD] Niepoprawny adres IP '$TargetIp'."
    exit 1
}
$IpBytes = $ParsedIp.GetAddressBytes()
$IsPrivateOrLoopback = (
    [System.Net.IPAddress]::IsLoopback($ParsedIp) -or
    ($IpBytes.Length -eq 4 -and (
        $IpBytes[0] -eq 10 -or
        ($IpBytes[0] -eq 172 -and $IpBytes[1] -ge 16 -and $IpBytes[1] -le 31) -or
        ($IpBytes[0] -eq 192 -and $IpBytes[1] -eq 168)
    ))
)
if (-not $IsPrivateOrLoopback) {
    Write-Error "[BLOKADA] Adres '$TargetIp' nie należy do pętli zwrotnej ani prywatnej sieci lokalnej (RFC 1918)."
    exit 1
}

$EffectiveUser = if ($TestHtmlLogin) { "<img_src=x_onerror=alert(1)>" } else { $Username }

Write-Host "[INFO] Generowanie $Count zdarzeń Event ID 4625 przez \\$TargetIp\IPC$ (konto: $EffectiveUser)..." -ForegroundColor Cyan

for ($i = 1; $i -le $Count; $i++) {
    $WrongPass = "WrongLabPass_$i!"
    # Wywołanie net.exe bezpośrednio z argumentami (bez powłoki pośredniej) wywołuje logowanie sieciowe (LogonType 3)
    $null = & net.exe use "\\$TargetIp\IPC$" $WrongPass "/user:$EffectiveUser" 2>&1
    Write-Host "  [$i/$Count] Wysłano nieudaną próbę uwierzytelnienia SMB do $TargetIp."
    Start-Sleep -Milliseconds 250
}

Write-Host "[OK] Zakończono. Uwaga: odczyt dziennika 'Security' (Event ID 4625) przez backend FastAPI wymaga uruchomienia terminala z uprawnieniami Administratora (lub przynależności do grupy Czytelnicy dziennika zdarzeń)." -ForegroundColor Green
