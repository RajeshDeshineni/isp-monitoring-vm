# ==========================================
# LogMeIn Rescue Connectivity Diagnostic
# PowerShell 7.x on Ubuntu
# ==========================================

$Domain = "secure.logmeinrescue-enterprise.com"
$TimeStamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogDir = "/opt/isp_monitor/powershell/logs"
$LogFile = "/mnt/nas_powershell/Logs/Rescue-Network-Diag-$TimeStamp.txt"


$DnsServers = @("8.8.8.8","1.1.1.1","9.9.9.9")

# Ensure log directory exists
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir | Out-Null
}

"==== LogMeIn Rescue Network Diagnostic ====" | Out-File $LogFile
"Domain : $Domain" | Out-File $LogFile -Append
"Time   : $TimeStamp" | Out-File $LogFile -Append
"==========================================" | Out-File $LogFile -Append
"" | Out-File $LogFile -Append

$ResolvedIPs = @()

foreach ($dns in $DnsServers) {
    "Resolving via DNS: $dns" | Out-File $LogFile -Append

    $digOutput = dig @$dns $Domain +short 2>$null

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

"======= Unique Resolved IPs =======" | Out-File $LogFile -Append
$UniqueIPs | ForEach-Object { $_ | Out-File $LogFile -Append }
"==================================" | Out-File $LogFile -Append
"" | Out-File $LogFile -Append

foreach ($ip in $UniqueIPs) {

    "Tracing route to $ip over a maximum of 30 hops" | Out-File $LogFile -Append
    "" | Out-File $LogFile -Append

    traceroute -I -m 30 $ip 2>&1 | Out-File $LogFile -Append

    "" | Out-File $LogFile -Append
    "Ping statistics for $ip" | Out-File $LogFile -Append

    ping -c 5 $ip 2>&1 | Out-File $LogFile -Append

    "" | Out-File $LogFile -Append
    "--------------------------------------------" | Out-File $LogFile -Append
    "" | Out-File $LogFile -Append
}

"All tests completed." | Out-File $LogFile -Append
"Log saved to: $LogFile" | Out-File $LogFile -Append
