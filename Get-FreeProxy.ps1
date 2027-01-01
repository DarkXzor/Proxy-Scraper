<#
.SYNOPSIS
Grab free proxies from around the web.

.DESCRIPTION
Pulls proxy lists from a bunch of public sources, cleans them up, removes
duplicates, and can test which ones are actually working.

Works as a script or as a dot-sourced function. No modules needed.

.PARAMETER Protocol
Proxy type to fetch: All, HTTP, HTTPS, SOCKS4, SOCKS5. Default: All.

.PARAMETER Validate
Test proxies before saving/returning them. Slower, but you get a live list.

.PARAMETER ValidateUrl
URL used to test HTTP/HTTPS proxies. Default: http://www.gstatic.com/generate_204

.PARAMETER Timeout
Seconds to wait per request. Default: 10.

.PARAMETER Threads
How many proxies to test at once when -Validate is on. Default: 60.

.PARAMETER MaxValidate
Only test this many proxies (0 = test all). Handy for quick runs.

.PARAMETER OutFile
Save results to a specific file (.txt, .csv, or .json).
If you skip this, results go to ./proxies/ as txt, csv, and json.

.PARAMETER OutputDir
Folder for exported files when -OutFile is not used. Default: ./proxies

.PARAMETER Quiet
Less console noise.

.PARAMETER PassThru
Print proxy objects to the pipeline. Without this, the script just saves
files and shows a summary (much nicer in a terminal).

.EXAMPLE
.\Get-FreeProxy.ps1
# grabs everything and saves to ./proxies/

.EXAMPLE
.\Get-FreeProxy.ps1 -Protocol SOCKS5 -Validate
# grabs SOCKS5 proxies and keeps only the ones that respond

.EXAMPLE
.\Get-FreeProxy.ps1 -Validate -MaxValidate 500 -Threads 100 -OutFile .\working.txt
# quick check: test 500 proxies, save working ones to working.txt

.EXAMPLE
.\Get-FreeProxy.ps1 -Protocol HTTP -PassThru | Where-Object LatencyMs -lt 2000
# pipe live objects into your own filter

.EXAMPLE
. .\Get-FreeProxy.ps1
Get-FreeProxy -Protocol HTTP -Validate | Select-Object -Expand Url
# dot-source it and use the function directly
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'HTTP', 'HTTPS', 'SOCKS4', 'SOCKS5')]
    [string]$Protocol = 'All',

    [switch]$Validate,

    [string]$ValidateUrl = 'http://www.gstatic.com/generate_204',

    [ValidateRange(3, 120)]
    [int]$Timeout = 10,

    [ValidateRange(1, 300)]
    [int]$Threads = 60,

    [ValidateRange(0, [int]::MaxValue)]
    [int]$MaxValidate = 0,

    [string]$OutFile = '',

    [string]$OutputDir = '',

    [switch]$Quiet,

    [switch]$PassThru
)

function Get-FreeProxy {
    [CmdletBinding()]
    param(
        [ValidateSet('All', 'HTTP', 'HTTPS', 'SOCKS4', 'SOCKS5')]
        [string]$Protocol = 'All',

        [switch]$Validate,

        [string]$ValidateUrl = 'http://www.gstatic.com/generate_204',

        [ValidateRange(3, 120)]
        [int]$Timeout = 10,

        [ValidateRange(1, 300)]
        [int]$Threads = 60,

        [ValidateRange(0, [int]::MaxValue)]
        [int]$MaxValidate = 0,

        [string]$OutFile = '',

        [string]$OutputDir = '',

        [switch]$Quiet,

        [switch]$PassThru
    )

    $ErrorActionPreference = 'Stop'
    $script:QuietMode = [bool]$Quiet
    $script:TimeoutSec = $Timeout
    $script:WantedProtocol = $Protocol
    $script:UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) PowerShell/ProxyScraper'

    function Write-Status {
        param(
            [string]$Message,
            [ValidateSet('info','ok','warn','bad','dim')]
            [string]$Kind = 'info'
        )
        if ($script:QuietMode -and $Kind -ne 'bad') { return }
        $color = switch ($Kind) {
            'info' { 'Cyan' }
            'ok'   { 'Green' }
            'warn' { 'Yellow' }
            'bad'  { 'Red' }
            'dim'  { 'DarkGray' }
        }
        $prefix = switch ($Kind) {
            'info' { '[*]' }
            'ok'   { '[+]' }
            'warn' { '[!]' }
            'bad'  { '[x]' }
            'dim'  { '   ' }
        }
        Write-Host "$prefix $Message" -ForegroundColor $color
    }

    function Enable-Tls {
        try {
            $p = [Net.SecurityProtocolType]::Tls12
            $names = [enum]::GetNames([Net.SecurityProtocolType])
            if ($names -contains 'Tls13') { $p = $p -bor [Net.SecurityProtocolType]::Tls13 }
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor $p
        } catch { }
    }

    function Test-IPv4 {
        param([string]$IP)
        if ([string]::IsNullOrWhiteSpace($IP)) { return $false }
        $addr = $null
        if (-not [System.Net.IPAddress]::TryParse($IP.Trim(), [ref]$addr)) { return $false }
        if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
        $b = $addr.GetAddressBytes()
        if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
        return $true
    }

    function Normalize-Protocol {
        param([string]$Value)
        if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
        switch -Regex ($Value.Trim().ToUpperInvariant()) {
            '^HTTPS$'    { return 'HTTPS' }
            '^HTTP$'     { return 'HTTP' }
            '^SOCKS5$'   { return 'SOCKS5' }
            '^SOCKS4A?$' { return 'SOCKS4' }
            '^SSL$'      { return 'HTTPS' }
            default      { return $null }
        }
    }

    function Want-Protocol {
        param([string]$P)
        if ($script:WantedProtocol -eq 'All') { return $true }
        return $P.ToUpperInvariant() -eq $script:WantedProtocol.ToUpperInvariant()
    }

    function New-Proxy {
        param(
            [string]$IP,
            [int]$Port,
            [string]$Proto,
            [string]$Source,
            [string]$Country = '',
            [string]$Anonymity = ''
        )
        [pscustomobject]@{
            IP        = $IP
            Port      = $Port
            Protocol  = $Proto.ToUpperInvariant()
            Address   = ("{0}:{1}" -f $IP, $Port)
            Url       = ("{0}://{1}:{2}" -f $Proto.ToLowerInvariant(), $IP, $Port)
            Country   = $Country
            Anonymity = $Anonymity
            Source    = $Source
            Alive     = $null
            LatencyMs = $null
        }
    }

    function Read-WebText {
        param([string]$Url)
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = 'GET'
        $req.Timeout = $script:TimeoutSec * 1000
        $req.ReadWriteTimeout = $script:TimeoutSec * 1000
        $req.UserAgent = $script:UserAgent
        $req.Accept = '*/*'
        $req.Headers.Add('Accept-Language', 'en-US,en;q=0.9')
        $req.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $req.KeepAlive = $false
        $resp = $null
        $reader = $null
        try {
            $resp = $req.GetResponse()
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            return $reader.ReadToEnd()
        }
        finally {
            if ($reader) { $reader.Dispose() }
            if ($resp) { $resp.Dispose() }
        }
    }

    function Parse-Lines {
        param([string]$Text, [string]$DefaultProtocol, [string]$Source)
        $out = New-Object System.Collections.Generic.List[object]
        if ([string]::IsNullOrWhiteSpace($Text)) { return $out }
        foreach ($line in ($Text -split "`r?`n")) {
            $t = $line.Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            $p = $DefaultProtocol
            $body = $t
            if ($t -match '^(?<s>https?|socks4a?|socks5)://(?<rest>.+)$') {
                $np = Normalize-Protocol $Matches['s']
                if ($np) { $p = $np }
                $body = $Matches['rest']
            }
            if ($body -match '(?<ip>(?:\d{1,3}\.){3}\d{1,3})\s*:\s*(?<port>\d{2,5})') {
                $ip = $Matches['ip']
                $port = 0
                if (-not [int]::TryParse($Matches['port'], [ref]$port)) { continue }
                if (-not (Test-IPv4 $ip)) { continue }
                if ($port -lt 1 -or $port -gt 65535) { continue }
                if (-not (Want-Protocol $p)) { continue }
                $out.Add((New-Proxy -IP $ip -Port $port -Proto $p -Source $Source))
            }
        }
        return $out
    }

    function Parse-HtmlTable {
        param([string]$Html, [string]$Source, [string]$DefaultProtocol = 'HTTP')
        $out = New-Object System.Collections.Generic.List[object]
        if ([string]::IsNullOrWhiteSpace($Html)) { return $out }
        $rowPattern = '(?is)<tr>\s*<td>\s*(?<ip>(?:\d{1,3}\.){3}\d{1,3})\s*</td>\s*<td>\s*(?<port>\d{2,5})\s*</td>\s*<td[^>]*>.*?</td>\s*<td[^>]*>(?<country>[^<]*)</td>\s*<td[^>]*>(?<anon>[^<]*)</td>\s*<td[^>]*>.*?</td>\s*<td[^>]*>(?<https>[^<]*)</td>'
        $ms = [System.Text.RegularExpressions.Regex]::Matches($Html, $rowPattern)
        foreach ($m in $ms) {
            $ip = $m.Groups['ip'].Value.Trim()
            $port = 0
            if (-not [int]::TryParse($m.Groups['port'].Value.Trim(), [ref]$port)) { continue }
            if (-not (Test-IPv4 $ip)) { continue }
            if ($port -lt 1 -or $port -gt 65535) { continue }
            $https = $m.Groups['https'].Value.Trim().ToLowerInvariant()
            $p = if ($https -eq 'yes') { 'HTTPS' } else { $DefaultProtocol }
            if (-not (Want-Protocol $p)) { continue }
            $out.Add((New-Proxy -IP $ip -Port $port -Proto $p -Source $Source -Country $m.Groups['country'].Value.Trim() -Anonymity $m.Groups['anon'].Value.Trim()))
        }
        if ($out.Count -eq 0) {
            foreach ($r in (Parse-Lines -Text $Html -DefaultProtocol $DefaultProtocol -Source $Source)) { $out.Add($r) }
        }
        return $out
    }

    function Parse-Spys {
        param([string]$Text, [string]$Source, [string]$DefaultProtocol = 'HTTP')
        $out = New-Object System.Collections.Generic.List[object]
        if ([string]::IsNullOrWhiteSpace($Text)) { return $out }
        foreach ($line in ($Text -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -match '^(?<ip>(?:\d{1,3}\.){3}\d{1,3}):(?<port>\d{2,5})\s+(?<cc>[A-Z]{2})-(?<anon>[HNA!]{1,2})(?<ssl>[-S!]*)') {
                $ip = $Matches['ip']
                $port = 0
                if (-not [int]::TryParse($Matches['port'], [ref]$port)) { continue }
                if (-not (Test-IPv4 $ip)) { continue }
                if ($port -lt 1 -or $port -gt 65535) { continue }
                $p = if ($Matches['ssl'] -match 'S') { 'HTTPS' } else { $DefaultProtocol }
                if (-not (Want-Protocol $p)) { continue }
                $out.Add((New-Proxy -IP $ip -Port $port -Proto $p -Source $Source -Country $Matches['cc'] -Anonymity $Matches['anon']))
            }
        }
        return $out
    }

    function Parse-Geonode {
        param([string]$Json, [string]$Source)
        $out = New-Object System.Collections.Generic.List[object]
        if ([string]::IsNullOrWhiteSpace($Json)) { return $out }
        try { $obj = $Json | ConvertFrom-Json } catch { return $out }
        $items = @()
        if ($obj -and $obj.PSObject.Properties['data']) { $items = @($obj.data) }
        foreach ($item in $items) {
            if (-not $item) { continue }
            $ip = [string]$item.ip
            $port = 0
            if (-not [int]::TryParse([string]$item.port, [ref]$port)) { continue }
            if (-not (Test-IPv4 $ip)) { continue }
            if ($port -lt 1 -or $port -gt 65535) { continue }
            $protos = @('http')
            if ($item.PSObject.Properties['protocols']) { $protos = @($item.protocols) }
            $country = ''
            $anon = ''
            if ($item.PSObject.Properties['country']) { $country = [string]$item.country }
            if ($item.PSObject.Properties['anonymityLevel']) { $anon = [string]$item.anonymityLevel }
            foreach ($proto in $protos) {
                $p = Normalize-Protocol ([string]$proto)
                if (-not $p) { continue }
                if (-not (Want-Protocol $p)) { continue }
                $out.Add((New-Proxy -IP $ip -Port $port -Proto $p -Source $Source -Country $country -Anonymity $anon))
            }
        }
        return $out
    }

    function Get-Sources {
        $list = New-Object System.Collections.Generic.List[object]
        $add = {
            param($Name, $Url, $Kind, $Proto)
            $list.Add([pscustomobject]@{ Name=$Name; Url=$Url; Kind=$Kind; Protocol=$Proto })
        }

        & $add 'proxyscrape-http'   'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all' 'lines' 'HTTP'
        & $add 'proxyscrape-socks4' 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all' 'lines' 'SOCKS4'
        & $add 'proxyscrape-socks5' 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all' 'lines' 'SOCKS5'

        & $add 'proxylistdl-http'   'https://www.proxy-list.download/api/v1/get?type=http'   'lines' 'HTTP'
        & $add 'proxylistdl-https'  'https://www.proxy-list.download/api/v1/get?type=https'  'lines' 'HTTPS'
        & $add 'proxylistdl-socks4' 'https://www.proxy-list.download/api/v1/get?type=socks4' 'lines' 'SOCKS4'
        & $add 'proxylistdl-socks5' 'https://www.proxy-list.download/api/v1/get?type=socks5' 'lines' 'SOCKS5'

        & $add 'speedx-http'   'https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt'   'lines' 'HTTP'
        & $add 'speedx-socks4' 'https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks4.txt' 'lines' 'SOCKS4'
        & $add 'speedx-socks5' 'https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt' 'lines' 'SOCKS5'

        & $add 'monosans-http'   'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt'   'lines' 'HTTP'
        & $add 'monosans-socks4' 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt' 'lines' 'SOCKS4'
        & $add 'monosans-socks5' 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt' 'lines' 'SOCKS5'

        & $add 'hookzof-socks5' 'https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt' 'lines' 'SOCKS5'
        & $add 'clarketm'       'https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt' 'lines' 'HTTP'

        & $add 'jetkai-http'   'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt'   'lines' 'HTTP'
        & $add 'jetkai-https'  'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt'  'lines' 'HTTPS'
        & $add 'jetkai-socks4' 'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt' 'lines' 'SOCKS4'
        & $add 'jetkai-socks5' 'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt' 'lines' 'SOCKS5'

        & $add 'mmpx12-http'   'https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt'   'lines' 'HTTP'
        & $add 'mmpx12-https'  'https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt'  'lines' 'HTTPS'
        & $add 'mmpx12-socks4' 'https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks4.txt' 'lines' 'SOCKS4'
        & $add 'mmpx12-socks5' 'https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt' 'lines' 'SOCKS5'

        & $add 'roosterkid-https'  'https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt'  'lines' 'HTTPS'
        & $add 'roosterkid-socks4' 'https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt' 'lines' 'SOCKS4'
        & $add 'roosterkid-socks5' 'https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt' 'lines' 'SOCKS5'

        & $add 'proxyspace-http'   'https://proxyspace.pro/http.txt'   'lines' 'HTTP'
        & $add 'proxyspace-https'  'https://proxyspace.pro/https.txt'  'lines' 'HTTPS'
        & $add 'proxyspace-socks4' 'https://proxyspace.pro/socks4.txt' 'lines' 'SOCKS4'
        & $add 'proxyspace-socks5' 'https://proxyspace.pro/socks5.txt' 'lines' 'SOCKS5'

        & $add 'openproxylist-http'   'https://openproxylist.xyz/http.txt'   'lines' 'HTTP'
        & $add 'openproxylist-socks4' 'https://openproxylist.xyz/socks4.txt' 'lines' 'SOCKS4'
        & $add 'openproxylist-socks5' 'https://openproxylist.xyz/socks5.txt' 'lines' 'SOCKS5'

        & $add 'spys-http'  'https://spys.me/proxy.txt' 'spys' 'HTTP'
        & $add 'spys-socks' 'https://spys.me/socks.txt' 'spys' 'SOCKS5'

        & $add 'proxyscan-http'   'https://www.proxyscan.io/download?type=http'   'lines' 'HTTP'
        & $add 'proxyscan-https'  'https://www.proxyscan.io/download?type=https'  'lines' 'HTTPS'
        & $add 'proxyscan-socks4' 'https://www.proxyscan.io/download?type=socks4' 'lines' 'SOCKS4'
        & $add 'proxyscan-socks5' 'https://www.proxyscan.io/download?type=socks5' 'lines' 'SOCKS5'

        & $add 'geonode-1' 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc' 'geonode' 'ALL'
        & $add 'geonode-2' 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=2&sort_by=lastChecked&sort_type=desc' 'geonode' 'ALL'
        & $add 'geonode-3' 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=3&sort_by=lastChecked&sort_type=desc' 'geonode' 'ALL'

        & $add 'free-proxy-list' 'https://free-proxy-list.net/'    'html' 'HTTP'
        & $add 'sslproxies'      'https://www.sslproxies.org/'     'html' 'HTTPS'
        & $add 'us-proxy'        'https://www.us-proxy.org/'       'html' 'HTTP'
        & $add 'socks-proxy'     'https://www.socks-proxy.net/'    'html' 'SOCKS4'

        & $add 'proxifly-http'   'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt'   'lines' 'HTTP'
        & $add 'proxifly-https'  'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt'  'lines' 'HTTPS'
        & $add 'proxifly-socks4' 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt' 'lines' 'SOCKS4'
        & $add 'proxifly-socks5' 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt' 'lines' 'SOCKS5'

        & $add 'aliilapro-http'   'https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt'   'lines' 'HTTP'
        & $add 'aliilapro-socks4' 'https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks4.txt' 'lines' 'SOCKS4'
        & $add 'aliilapro-socks5' 'https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt' 'lines' 'SOCKS5'

        & $add 'zaeem-http'   'https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt'   'lines' 'HTTP'
        & $add 'zaeem-https'  'https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/https.txt'  'lines' 'HTTPS'
        & $add 'zaeem-socks4' 'https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks4.txt' 'lines' 'SOCKS4'
        & $add 'zaeem-socks5' 'https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt' 'lines' 'SOCKS5'

        & $add 'vakhov-http'   'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt'   'lines' 'HTTP'
        & $add 'vakhov-https'  'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt'  'lines' 'HTTPS'
        & $add 'vakhov-socks4' 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks4.txt' 'lines' 'SOCKS4'
        & $add 'vakhov-socks5' 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt' 'lines' 'SOCKS5'

        & $add 'prxchk-http'   'https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt'   'lines' 'HTTP'
        & $add 'prxchk-socks4' 'https://raw.githubusercontent.com/prxchk/proxy-list/main/socks4.txt' 'lines' 'SOCKS4'
        & $add 'prxchk-socks5' 'https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt' 'lines' 'SOCKS5'

        return $list
    }

    function Fetch-Source {
        param($Source)
        $name = $Source.Name
        $proto = $Source.Protocol
        if ($proto -ne 'ALL' -and $script:WantedProtocol -ne 'All' -and $proto.ToUpperInvariant() -ne $script:WantedProtocol.ToUpperInvariant()) {
            return [pscustomobject]@{ Name=$name; Ok=$true; Skipped=$true; Items=@() }
        }
        try {
            $text = Read-WebText -Url $Source.Url
            $items = switch ($Source.Kind) {
                'lines'   { @(Parse-Lines -Text $text -DefaultProtocol $proto -Source $name) }
                'html'    { @(Parse-HtmlTable -Html $text -Source $name -DefaultProtocol $proto) }
                'spys'    { @(Parse-Spys -Text $text -Source $name -DefaultProtocol $proto) }
                'geonode' { @(Parse-Geonode -Json $text -Source $name) }
                default   { @(Parse-Lines -Text $text -DefaultProtocol $proto -Source $name) }
            }
            return [pscustomobject]@{ Name=$name; Ok=$true; Skipped=$false; Items=$items }
        }
        catch {
            return [pscustomobject]@{ Name=$name; Ok=$false; Skipped=$false; Items=@(); Error=$_.Exception.Message }
        }
    }

    function Merge-Proxies {
        param([object[]]$Items)
        $seen = @{}
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($p in $Items) {
            if (-not $p) { continue }
            $key = '{0}|{1}|{2}' -f $p.Protocol.ToUpperInvariant(), $p.IP, $p.Port
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $out.Count
                $out.Add($p)
            } else {
                $idx = $seen[$key]
                $existing = $out[$idx]
                if ([string]::IsNullOrWhiteSpace($existing.Country) -and $p.Country) { $existing.Country = $p.Country }
                if ([string]::IsNullOrWhiteSpace($existing.Anonymity) -and $p.Anonymity) { $existing.Anonymity = $p.Anonymity }
            }
        }
        return $out
    }

    function Test-Tcp {
        param([string]$IP, [int]$Port, [int]$TimeoutMs)
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $client.BeginConnect($IP, $Port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
            $client.EndConnect($ar) | Out-Null
            return $true
        } catch { return $false }
        finally { try { $client.Close() } catch {}; try { $client.Dispose() } catch {} }
    }

    function Test-Socks5 {
        param([string]$IP, [int]$Port, [int]$TimeoutMs)
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $client.BeginConnect($IP, $Port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
            $client.EndConnect($ar) | Out-Null
            $client.ReceiveTimeout = $TimeoutMs
            $client.SendTimeout = $TimeoutMs
            $stream = $client.GetStream()
            $hello = [byte[]](0x05,0x01,0x00)
            $stream.Write($hello, 0, $hello.Length)
            $stream.Flush()
            $buf = New-Object byte[] 2
            $read = 0
            $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
            while ($read -lt 2 -and [DateTime]::UtcNow -lt $deadline) {
                if ($stream.DataAvailable) {
                    $n = $stream.Read($buf, $read, 2 - $read)
                    if ($n -le 0) { break }
                    $read += $n
                } else { Start-Sleep -Milliseconds 10 }
            }
            return ($read -ge 2 -and $buf[0] -eq 0x05 -and $buf[1] -ne 0xFF)
        } catch { return $false }
        finally { try { $client.Close() } catch {}; try { $client.Dispose() } catch {} }
    }

    function Test-Socks4 {
        param([string]$IP, [int]$Port, [int]$TimeoutMs)
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $client.BeginConnect($IP, $Port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
            $client.EndConnect($ar) | Out-Null
            $client.ReceiveTimeout = $TimeoutMs
            $client.SendTimeout = $TimeoutMs
            $stream = $client.GetStream()
            $destIp = [System.Net.IPAddress]::Parse('1.1.1.1').GetAddressBytes()
            $packet = New-Object System.Collections.Generic.List[byte]
            $packet.Add([byte]0x04); $packet.Add([byte]0x01)
            $packet.Add([byte]0x00); $packet.Add([byte]0x50) # port 80
            $packet.AddRange($destIp)
            $packet.Add([byte]0x00)
            $bytes = $packet.ToArray()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
            $buf = New-Object byte[] 8
            $read = 0
            $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
            while ($read -lt 2 -and [DateTime]::UtcNow -lt $deadline) {
                if ($stream.DataAvailable) {
                    $n = $stream.Read($buf, $read, 8 - $read)
                    if ($n -le 0) { break }
                    $read += $n
                } else { Start-Sleep -Milliseconds 10 }
            }
            return ($read -ge 2 -and $buf[0] -eq 0x00 -and ($buf[1] -eq 0x5A -or $buf[1] -eq 0x5B -or $buf[1] -eq 0x5C -or $buf[1] -eq 0x5D))
        } catch { return $false }
        finally { try { $client.Close() } catch {}; try { $client.Dispose() } catch {} }
    }

    function Test-HttpProxy {
        param([string]$IP, [int]$Port, [int]$TimeoutMs, [string]$Url)
        $req = $null
        $resp = $null
        try {
            $req = [System.Net.HttpWebRequest]::Create($Url)
            $req.Method = 'GET'
            $req.Timeout = $TimeoutMs
            $req.ReadWriteTimeout = $TimeoutMs
            $req.UserAgent = $script:UserAgent
            $req.Proxy = New-Object System.Net.WebProxy(("http://{0}:{1}" -f $IP, $Port))
            $req.KeepAlive = $false
            $req.AllowAutoRedirect = $false
            $resp = $req.GetResponse()
            $http = $resp -as [System.Net.HttpWebResponse]
            if ($http) {
                $code = [int]$http.StatusCode
                # 204 is expected for generate_204; accept any 2xx-3xx as alive
                return ($code -ge 200 -and $code -lt 500)
            }
            return $true
        } catch {
            # Some proxies return errors but are alive; connection-level failures land here.
            # Distinguish: WebException with response means the proxy connected.
            if ($_.Exception -is [System.Net.WebException]) {
                $we = [System.Net.WebException]$_.Exception
                if ($we.Response) {
                    try { $we.Response.Close() } catch {}
                    return $true
                }
            }
            return $false
        }
        finally {
            if ($resp) { try { $resp.Close() } catch {}; try { $resp.Dispose() } catch {} }
        }
    }

    function Test-OneProxy {
        param($Proxy, [int]$TimeoutMs, [string]$Url)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ok = $false
        try {
            switch ($Proxy.Protocol.ToUpperInvariant()) {
                'HTTP'   { $ok = Test-HttpProxy -IP $Proxy.IP -Port $Proxy.Port -TimeoutMs $TimeoutMs -Url $Url }
                'HTTPS'  { $ok = Test-HttpProxy -IP $Proxy.IP -Port $Proxy.Port -TimeoutMs $TimeoutMs -Url $Url }
                'SOCKS5' { $ok = Test-Socks5 -IP $Proxy.IP -Port $Proxy.Port -TimeoutMs $TimeoutMs }
                'SOCKS4' { $ok = Test-Socks4 -IP $Proxy.IP -Port $Proxy.Port -TimeoutMs $TimeoutMs }
                default  { $ok = Test-Tcp -IP $Proxy.IP -Port $Proxy.Port -TimeoutMs $TimeoutMs }
            }
        } catch { $ok = $false }
        $sw.Stop()
        $Proxy.Alive = [bool]$ok
        $Proxy.LatencyMs = [int]$sw.ElapsedMilliseconds
        return $Proxy
    }

    function Test-Proxies {
        param([object[]]$Items, [int]$TimeoutMs, [string]$Url, [int]$ThreadCount)
        $total = $Items.Count
        if ($total -eq 0) { return @() }

        $funcNames = @('Test-OneProxy','Test-HttpProxy','Test-Tcp','Test-Socks5','Test-Socks4')
        $funcDefs = @{}
        foreach ($n in $funcNames) {
            $funcDefs[$n] = (Get-Command $n -CommandType Function).ScriptBlock
        }

        $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, [Math]::Max(1, $ThreadCount), $iss, $Host)
        $pool.Open()

        $worker = {
            param($Proxy, $TimeoutMs, $Url, $FuncDefs, $UA)
            foreach ($entry in $FuncDefs.GetEnumerator()) {
                Set-Item -Path ("Function:\{0}" -f $entry.Key) -Value $entry.Value
            }
            $script:UserAgent = $UA
            return (Test-OneProxy -Proxy $Proxy -TimeoutMs $TimeoutMs -Url $Url)
        }

        $jobs = New-Object System.Collections.Generic.List[object]
        foreach ($p in $Items) {
            $ps = [System.Management.Automation.PowerShell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($worker).AddArgument($p).AddArgument($TimeoutMs).AddArgument($Url).AddArgument($funcDefs).AddArgument($script:UserAgent)
            $handle = $ps.BeginInvoke()
            $jobs.Add([pscustomobject]@{ PS=$ps; Handle=$handle; Proxy=$p })
        }

        $done = 0
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($job in $jobs) {
            try {
                $res = $job.PS.EndInvoke($job.Handle)
                foreach ($r in $res) { if ($r) { $out.Add($r) } }
            }
            catch {
                $job.Proxy.Alive = $false
                $job.Proxy.LatencyMs = $null
                $out.Add($job.Proxy)
            }
            finally {
                try { $job.PS.Dispose() } catch {}
            }
            $done++
            if (-not $script:QuietMode -and ($done % 250 -eq 0 -or $done -eq $total)) {
                $pct = [Math]::Round(($done / $total) * 100, 0)
                $oldColor = [Console]::ForegroundColor
                try { [Console]::ForegroundColor = [System.ConsoleColor]::DarkGray; [Console]::WriteLine("    checked $done / $total ($pct%)") } finally { [Console]::ForegroundColor = $oldColor }
            }
        }

        try { $pool.Close() } catch {}
        try { $pool.Dispose() } catch {}
        return $out.ToArray()
    }

    function Save-Results {
        param([object[]]$Items, [string]$Path, [string]$Dir)
        $files = New-Object System.Collections.Generic.List[string]

        if ($Path) {
            $target = $Path
            $parent = Split-Path -Parent $target
            if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            $ext = [System.IO.Path]::GetExtension($target).ToLowerInvariant()
            switch ($ext) {
                '.csv'  { $Items | Select-Object IP,Port,Protocol,Address,Url,Country,Anonymity,Source,Alive,LatencyMs | Export-Csv -LiteralPath $target -NoTypeInformation -Encoding UTF8 }
                '.json' { $Items | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $target -Encoding UTF8 }
                default { $Items | ForEach-Object { $_.Url } | Set-Content -LiteralPath $target -Encoding UTF8 }
            }
            $files.Add((Resolve-Path -LiteralPath $target).Path)
            return @($files)
        }

        if (-not $Dir) { $Dir = Join-Path (Get-Location) 'proxies' }
        if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')

        $txt = Join-Path $Dir "proxies-$stamp.txt"
        $csv = Join-Path $Dir "proxies-$stamp.csv"
        $json = Join-Path $Dir "proxies-$stamp.json"
        $latest = Join-Path $Dir "proxies-latest.txt"

        $Items | ForEach-Object { $_.Url } | Set-Content -LiteralPath $txt -Encoding UTF8
        $Items | Select-Object IP,Port,Protocol,Address,Url,Country,Anonymity,Source,Alive,LatencyMs | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
        $Items | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $json -Encoding UTF8
        $Items | ForEach-Object { $_.Url } | Set-Content -LiteralPath $latest -Encoding UTF8

        $files.Add($txt); $files.Add($csv); $files.Add($json); $files.Add($latest)

        foreach ($g in ($Items | Group-Object Protocol)) {
            $p = Join-Path $Dir ("proxies-{0}.txt" -f $g.Name.ToLowerInvariant())
            $g.Group | ForEach-Object { $_.Address } | Set-Content -LiteralPath $p -Encoding UTF8
            $files.Add($p)
        }

        return @($files)
    }

    # ---- run ----
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Enable-Tls

    if (-not $script:QuietMode) {
        Write-Host ''
        Write-Host '  proxy-scraper' -ForegroundColor White
        Write-Host '  grabbing free proxies from public sources' -ForegroundColor DarkGray
        Write-Host ''
    }

    $sources = @(Get-Sources)
    Write-Status "checking $($sources.Count) sources (protocol: $Protocol)"

    $all = New-Object System.Collections.Generic.List[object]
    $okCount = 0
    $failCount = 0
    $skipCount = 0

    foreach ($s in $sources) {
        $r = Fetch-Source -Source $s
        if ($r.Skipped) { $skipCount++; continue }
        if ($r.Ok) {
            $okCount++
            foreach ($item in $r.Items) { $all.Add($item) }
            Write-Status -Kind 'ok' -Message ("{0,-24} {1,5}" -f $r.Name, $r.Items.Count)
        } else {
            $failCount++
            Write-Status -Kind 'warn' -Message ("{0,-24} failed ({1})" -f $r.Name, $r.Error)
        }
    }

    $merged = @(Merge-Proxies -Items $all.ToArray())
    $merged = @($merged | Sort-Object Protocol, IP, Port)
    Write-Status -Kind 'info' -Message "unique: $($merged.Count)  (raw: $($all.Count), ok: $okCount, failed: $failCount, skipped: $skipCount)"

    $final = @($merged)

    if ($Validate -and $final.Count -gt 0) {
        $toCheck = @($final)
        if ($MaxValidate -gt 0 -and $toCheck.Count -gt $MaxValidate) {
            Write-Status -Kind 'warn' -Message "testing first $MaxValidate only (set -MaxValidate 0 to test all)"
            $toCheck = @($toCheck | Select-Object -First $MaxValidate)
        }
        Write-Status "testing $($toCheck.Count) proxies ($Threads threads, ${Timeout}s timeout)"
        $checked = @(Test-Proxies -Items $toCheck -TimeoutMs ($Timeout * 1000) -Url $ValidateUrl -ThreadCount $Threads)

        if ($MaxValidate -gt 0 -and $final.Count -gt $MaxValidate) {
            $map = @{}
            foreach ($c in $checked) { $map["$($c.Protocol)|$($c.IP)|$($c.Port)"] = $c }
            $rebuilt = New-Object System.Collections.Generic.List[object]
            foreach ($p in $final) {
                $k = "$($p.Protocol)|$($p.IP)|$($p.Port)"
                if ($map.ContainsKey($k)) { $rebuilt.Add($map[$k]) } else { $rebuilt.Add($p) }
            }
            $final = $rebuilt.ToArray()
        } else {
            $final = @($checked)
        }

        $alive = @($final | Where-Object { $_.Alive -eq $true })
        $dead  = @($final | Where-Object { $_.Alive -eq $false })
        Write-Status -Kind 'ok' -Message "alive: $($alive.Count)  dead: $($dead.Count)"
        $export = $alive
    } else {
        $export = $final
    }

    $files = @()
    if ($export.Count -gt 0) {
        $files = @(Save-Results -Items $export -Path $OutFile -Dir $OutputDir)
        foreach ($f in $files) { Write-Status -Kind 'dim' -Message "saved $f" }
    } else {
        Write-Status -Kind 'warn' -Message "nothing to save"
    }

    $sw.Stop()
    if (-not $script:QuietMode) {
        $byProto = $export | Group-Object Protocol | Sort-Object Name
        Write-Host ''
        Write-Host ("  {0} proxies ready in {1}s" -f $export.Count, [Math]::Round($sw.Elapsed.TotalSeconds, 1)) -ForegroundColor White
        foreach ($g in $byProto) {
            Write-Host ("  {0,-7} {1}" -f $g.Name.ToLower(), $g.Count) -ForegroundColor DarkGray
        }
        Write-Host ''
    }

    return $export
}

# Run when executed as a script (not dot-sourced)
if ($MyInvocation.InvocationName -ne '.') {
    $params = @{}
    foreach ($key in $PSBoundParameters.Keys) { $params[$key] = $PSBoundParameters[$key] }
    $result = Get-FreeProxy @params
    if ($PassThru) {
        $result
    }
}
