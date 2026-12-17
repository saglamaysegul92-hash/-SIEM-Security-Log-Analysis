# SIEM lab: indeks olusturur, sentetik loglari yukler, sayiyi dogrular.
$ErrorActionPreference = "Stop"
$ca  = "D:\Elastic\elasticsearch-9.6.0\config\certs\http_ca.crt"
$url = "https://localhost:9200"
Set-Location $PSScriptRoot

$sec = Read-Host "elastic sifresi" -AsSecureString
$pw  = [System.Net.NetworkCredential]::new("", $sec).Password
$cfg = 'user = "elastic:' + $pw.Replace('\','\\').Replace('"','\"') + '"'

function Es { $cfg | curl.exe -s -K - --ssl-no-revoke --cacert $ca @args }

$kod = Es -o NUL -w "%{http_code}" "$url/siem-logs"
if ($kod -eq "401") { "Sifre yanlis."; return }
if ($kod -eq "000") { "Elasticsearch'e baglanilamadi."; return }
if ($kod -eq "404") {
  "Indeks olusturuluyor..."
  Es -X PUT "$url/siem-logs" -H "Content-Type: application/json" --data-binary "@mapping.json"
  ""
} else { "Indeks zaten var; ayni kimlikli kayitlar guncellenecek." }

"Loglar yukleniyor..."
$sonuc = Es -X POST "$url/siem-logs/_bulk?refresh=true" -H "Content-Type: application/x-ndjson" --data-binary "@siem-logs.ndjson" | ConvertFrom-Json
"Hata var mi: $($sonuc.errors)"
"Indeksteki kayit sayisi: $((Es "$url/siem-logs/_count" | ConvertFrom-Json).count)"
