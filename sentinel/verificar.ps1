# Confere (só leitura) o que o implantar.py criou no Azure. Usa o login do az.
#   powershell -ExecutionPolicy Bypass -File sentinel\verificar.ps1 -Assinatura <id>
param(
    [Parameter(Mandatory = $true)][string]$Assinatura
)
$ErrorActionPreference = 'Continue'
$grupo = 'rg-velar-honeypot-lab'
$ws = 'law-velar-honeypot-lab'
$base = "/subscriptions/$Assinatura/resourceGroups/$grupo/providers"
$wsId = "$base/Microsoft.OperationalInsights/workspaces/$ws"
$dcrId = "$base/Microsoft.Insights/dataCollectionRules/dcr-velar-honeypot"
$arm = 'https://management.azure.com'

Write-Host '== Workspace (teto diário em GB, retenção)'
az monitor log-analytics workspace show --resource-group $grupo --workspace-name $ws `
    --query "{regiao:location, teto_gb:workspaceCapping.dailyQuotaGb, reinicio_teto:workspaceCapping.quotaNextResetTime, retencao_dias:retentionInDays}" -o table

Write-Host '== Tabelas'
az monitor log-analytics workspace table show --resource-group $grupo --workspace-name $ws --name VelarHoneypot_CL `
    --query "{tabela:name, plano:plan, retencao:retentionInDays, total:totalRetentionInDays}" -o table
az monitor log-analytics workspace table show --resource-group $grupo --workspace-name $ws --name VelarHoneypotHash_CL `
    --query "{tabela:name, plano:plan, retencao:retentionInDays, total:totalRetentionInDays}" -o table

Write-Host '== Sentinel no workspace'
az rest --method get --url "$arm$wsId/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" `
    --query "{sentinel:name, id:id}" -o table

Write-Host '== Orçamento (só o grupo do laboratório)'
az rest --method get --url "$arm/subscriptions/$Assinatura/resourceGroups/$grupo/providers/Microsoft.Consumption/budgets/velar-honeypot-lab?api-version=2023-05-01" `
    --query "{valor:properties.amount, periodo:properties.timeGrain, gasto:properties.currentSpend.amount, moeda:properties.currentSpend.unit, avisos:length(keys(properties.notifications))}" -o table

Write-Host '== Papéis atribuídos na DCR'
az role assignment list --scope $dcrId --query "[].{papel:roleDefinitionName, quem:principalName, tipo:principalType}" -o table

Write-Host '== Papéis do aplicativo em toda a assinatura (deve ser só o da DCR)'
$appId = az ad app list --display-name velar-honeypot-sentinel-sender --query "[0].appId" -o tsv
az role assignment list --all --assignee $appId --query "[].{papel:roleDefinitionName, escopo:scope}" -o table

Write-Host '== Credenciais do aplicativo (só certificado, sem senha)'
az ad app credential list --id $appId --cert --query "[].{tipo:type, inicio:startDateTime, fim:endDateTime}" -o table
$senhas = @(az ad app credential list --id $appId --query "[].keyId" -o tsv | Where-Object { $_ })
Write-Host "senhas (client secrets): $($senhas.Count)"
