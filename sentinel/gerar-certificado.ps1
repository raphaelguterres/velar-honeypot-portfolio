# Gera a chave e o certificado do enviador em %USERPROFILE%\.velar-sentinel.
# A chave privada nunca sai dessa pasta; só o certificado público vai para o Azure.
#   powershell -ExecutionPolicy Bypass -File sentinel\gerar-certificado.ps1
param(
    [string]$OpenSsl = 'C:\Program Files\Git\mingw64\bin\openssl.exe'
)
$ErrorActionPreference = 'Stop'
# O openssl escreve o progresso no stderr; no PowerShell 5.1 isso viraria erro. Vale o código de saída.
function Invoke-OpenSsl { $ErrorActionPreference = 'Continue'; & $OpenSsl @args 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "openssl $($args[0]) falhou" } }

$pasta = Join-Path $env:USERPROFILE '.velar-sentinel'
$nome = 'velar-honeypot-sentinel-sender'
$chave = Join-Path $pasta "$nome.key.pem"
$pem = Join-Path $pasta "$nome.pem"
$der = Join-Path $pasta "$nome.der"

if (Test-Path $chave) {
    throw "Já existe uma chave em $chave. Nada foi alterado."
}
if (-not (Test-Path $OpenSsl)) {
    throw "openssl não encontrado em $OpenSsl"
}

New-Item -ItemType Directory -Force -Path $pasta | Out-Null
# Só o usuário atual acessa a pasta (sem herança de permissões)
& icacls $pasta /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls falhou' }

Invoke-OpenSsl req -x509 -newkey rsa:3072 -nodes -days 180 -subj "/CN=$nome" -keyout $chave -out $pem
Invoke-OpenSsl x509 -in $pem -outform DER -out $der

Write-Host "Pasta: $pasta"
Write-Host "Certificado público (vai para o Azure): $pem"
& $OpenSsl x509 -in $pem -noout -subject -enddate -fingerprint -sha256
Write-Host 'Permissões da pasta:'
& icacls $pasta
