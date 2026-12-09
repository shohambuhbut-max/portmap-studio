$ErrorActionPreference = "Stop"
$env:PATH = "C:\Program Files\Go\bin;" + $env:PATH
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

Write-Host "Building standalone AdvicePortMap.exe..." -ForegroundColor Cyan
go mod tidy
go build -trimpath -ldflags="-H=windowsgui -s -w" -o AdvicePortMap.exe ./cmd/adviceportmap
$fi = Get-Item .\AdvicePortMap.exe
Write-Host ("Built {0} ({1:N2} MB)" -f $fi.FullName, ($fi.Length / 1MB)) -ForegroundColor Green
