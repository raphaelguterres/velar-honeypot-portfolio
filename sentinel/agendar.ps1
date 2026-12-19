# Registra a tarefa "VELAR honeypot Sentinel": roda o enviador a cada 15 minutos
# enquanto o usuário estiver logado. -Simular só mostra o que seria registrado.
#   powershell -ExecutionPolicy Bypass -File sentinel\agendar.ps1 -Simular
#   powershell -ExecutionPolicy Bypass -File sentinel\agendar.ps1
param(
    [switch]$Simular
)
$ErrorActionPreference = 'Stop'

$nomeTarefa = 'VELAR honeypot Sentinel'
$repo = Split-Path -Parent $PSScriptRoot
$enviador = Join-Path $repo 'sentinel\enviador.py'
$config = Join-Path $env:USERPROFILE '.velar-sentinel\config.json'

$python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
# pythonw.exe (mesma instalação) evita abrir uma janela de console a cada 15 minutos
$pythonw = Join-Path (Split-Path -Parent $python) 'pythonw.exe'
if (Test-Path $pythonw) { $python = $pythonw }

if (-not (Test-Path $enviador)) { throw "enviador não encontrado: $enviador" }
if (-not $Simular -and -not (Test-Path $config)) { throw "config não encontrado: $config" }

$argumentos = "-I `"$enviador`" --config `"$config`""
$usuario = "$env:USERDOMAIN\$env:USERNAME"

Write-Host "Tarefa:     $nomeTarefa"
Write-Host "Gatilhos:   agora e a cada logon de $usuario, repetindo a cada 15 minutos, sem fim"
Write-Host "Programa:   $python"
Write-Host "Argumentos: $argumentos"
Write-Host "Pasta:      $repo"
Write-Host 'Conta:      só com o usuário logado, sem privilégio elevado'
Write-Host 'Regras:     uma execução por vez; tempo máximo de 30 minutos; roda na bateria'
if ($Simular) {
    Write-Host 'Simulação: nada foi registrado.'
    return
}

$acao = New-ScheduledTaskAction -Execute $python -Argument $argumentos -WorkingDirectory $repo
$gatilho = New-ScheduledTaskTrigger -AtLogOn -User $usuario
# O gatilho de logon não aceita repetição direto no PowerShell 5.1: copia a de um gatilho -Once
$repeticao = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
$gatilho.Repetition = $repeticao.Repetition
# Começa já, sem esperar o próximo logon
$agora = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$conta = New-ScheduledTaskPrincipal -UserId $usuario -LogonType Interactive -RunLevel Limited
$regras = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $nomeTarefa -Action $acao -Trigger @($gatilho, $agora) -Principal $conta -Settings $regras `
    -Description 'Envia os eventos novos do honeypot ao Microsoft Sentinel (repositório velar-honeypot).' | Out-Null
Write-Host "Registrada. Para tirar: Unregister-ScheduledTask -TaskName '$nomeTarefa'"
