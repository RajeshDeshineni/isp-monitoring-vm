# ==========================================================
# LogMeIn + ProctorU Connectivity Diagnostic (HYDE-style)
# PowerShell 7.x on Ubuntu
# ==========================================================

$Domains = @(
    "secure.logmeinrescue-enterprise.com",
    "go.proctoru.com"
)

$TimeStamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogDir = "/mnt/nas_powershell/Logs"
$LogFile = "$LogDir/ISP-Diag-$TimeStamp.txt"

$DnsServers = @("8.8.8.8","1.1.1.1","9.9.9.9","208.67.222.222")

# Ensure NAS log directory exists
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

"==== ISP Connectivity Diagnostic (HYDE-style) ====" | Out-File $LogFile
"Time : $TimeStamp" | Out-File $LogFile -Append
"=================================================" | Out-File $LogFile -Append
"" | Out-File $LogFile -Append

foreach ($Domain in $Domains) {

    "Domain : $Domain" | Out-File $LogFile -Append
    "---------------------------------------------" | Out-File $LogFile -Append

    $ResolvedIPs = @()

    foreach ($dns in $DnsServers) {
        "Resolving via DNS: $dns" | Out-File $LogFile -Append

        $digOutput = & dig "@$dns" $Domain +short 2>$null

        if ($digOutput) {
            foreach ($ip in $digOutput) {
                if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') {
                    $ResolvedIPs += $ip
                    "  Found IP: $ip" | Out-File $LogFile -Append
                }
            }
        } else {
            "  No IPs resolved" | Out-File $LogFile -Append
        }

        "" | Out-File $LogFile -Append
    }

    $UniqueIPs = $ResolvedIPs | Sort-Object -Unique

    "Unique IPs:" | Out-File $LogFile -Append
    $UniqueIPs | ForEach-Object { "  $_" | Out-File $LogFile -Append }
    "" | Out-File $LogFile -Append

    foreach ($ip in $UniqueIPs) {

        "==========================================" | Out-File $LogFile -Append
        "Testing IP: $ip" | Out-File $LogFile -Append
        "==========================================" | Out-File $LogFile -Append
        "" | Out-File $LogFile -Append

        "Traceroute (ICMP) – Max 30 hops" | Out-File $LogFile -Append
        "------------------------------------------" | Out-File $LogFile -Append
        traceroute -I -m 30 $ip | Out-File $LogFile -Append

        "" | Out-File $LogFile -Append
        "Ping Results (20 packets)" | Out-File $LogFile -Append
        "------------------------------------------" | Out-File $LogFile -Append
        ping -c 20 $ip | Out-File $LogFile -Append
        "" | Out-File $LogFile -Append
    }

    "" | Out-File $LogFile -Append
}

"All tests completed." | Out-File $LogFile -Append
"Log saved to: $LogFile" | Out-File $LogFile -Append
