. (Join-Path $PSScriptRoot 'Get-FreeProxy.ps1')
$v = Get-FreeProxy -Protocol HTTP -Timeout 6 -Validate -MaxValidate 30 -Threads 30 -OutputDir (Join-Path $PSScriptRoot 'out-val5')
"---"
"RETURNED=$($v.Count)"
