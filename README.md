# PowerShell tool: proxy-scraper

A small PowerShell tool that grabs free proxies (HTTP, HTTPS, SOCKS4, SOCKS5) from public sources, dedupes them, and can test which ones are alive.

No modules. Works on Windows PowerShell 5.1 and PowerShell 7+.

## What it does

- Pulls from ~60 public sources (ProxyScrape, Geonode, GitHub lists, spys.me, free-proxy-list, sslproxies, and more)
- Filters by protocol
- Removes duplicates and private/reserved IPs
- Optional live check (HTTP/HTTPS through a real request, SOCKS4/SOCKS5 handshake)
- Saves as `.txt`, `.csv`, and `.json`
- Can be dot-sourced and used in your own pipeline

## Quick start

```powershell
# grab everything
.\Get-FreeProxy.ps1

# only SOCKS5
.\Get-FreeProxy.ps1 -Protocol SOCKS5

# grab + test, keep the ones that respond
.\Get-FreeProxy.ps1 -Validate

# quick test run (first 500 only)
.\Get-FreeProxy.ps1 -Validate -MaxValidate 500 -Threads 100

# save to a specific file
.\Get-FreeProxy.ps1 -Validate -OutFile .\working.txt

# pipe into your own stuff
.\Get-FreeProxy.ps1 -Protocol HTTP -PassThru | Where-Object LatencyMs -lt 2000 | Select-Object -Expand Url
```

## Use it from your profile

Drop this in your PowerShell profile (`$PROFILE`) so `Get-FreeProxy` is always available:

```powershell
. "C:\path\to\proxy-scraper\Get-FreeProxy.ps1"
```

Then from any terminal:

```powershell
Get-FreeProxy -Protocol SOCKS5 -Validate -MaxValidate 300
Get-FreeProxy -Protocol HTTP -PassThru | Select-Object -First 10 Address, LatencyMs
```

## Options

| Flag | Default | What it does |
|---|---:|---|
| `-Protocol` | `All` | `All`, `HTTP`, `HTTPS`, `SOCKS4`, `SOCKS5` |
| `-Validate` | off | Test proxies before saving |
| `-ValidateUrl` | `http://www.gstatic.com/generate_204` | URL used for HTTP/HTTPS tests |
| `-Timeout` | `10` | Seconds per request |
| `-Threads` | `60` | Parallel checks when validating |
| `-MaxValidate` | `0` | Limit how many to test (`0` = all) |
| `-OutFile` | | Save to a specific file (`.txt`/`.csv`/`.json`) |
| `-OutputDir` | `./proxies` | Folder for auto-named exports |
| `-Quiet` | off | Less output |
| `-PassThru` | off | Emit objects to the pipeline |

## Output

When you don't pass `-OutFile`, the script writes to `./proxies/`:

- `proxies-<timestamp>.txt` — `protocol://ip:port` lines
- `proxies-<timestamp>.csv` — full records
- `proxies-<timestamp>.json` — full records as JSON
- `proxies-latest.txt` — always the most recent run
- `proxies-http.txt`, `proxies-socks5.txt`, etc. — per-protocol lists

Each record has: `IP`, `Port`, `Protocol`, `Address`, `Url`, `Country`, `Anonymity`, `Source`, `Alive`, `LatencyMs`.

## Notes

- Free proxies die fast. Use `-Validate` if you actually need working ones.
- Some sources go offline or rate-limit; the script skips them and keeps going.
- SOCKS checks confirm the proxy handshake. That means the proxy is up, not that its exit IP is clean.
- Validation is parallel but still bounded by your timeout. For big lists, start with `-MaxValidate`.
- ah readme.md build with ai im lazy as fuck to make one

## License

MIT
