param(
    [string]$ResourceGroup = "rg-aegis-honeypot",
    [string]$Location = "koreacentral",
    [string]$VmName = "vm-aegis-honeypot",
    [string]$VmSize = "Standard_B1s",
    [string]$AdminUser = "aegisadmin",
    [Parameter(Mandatory=$true)][string]$AdminIp,
    [Parameter(Mandatory=$true)][string]$SshPublicKeyPath
)

$ErrorActionPreference = "Stop"
$CloudInit = Join-Path $PSScriptRoot "cloud-init.yaml"

Write-Host "[1/4] Creating Resource Group $ResourceGroup in $Location..."
az group create --name $ResourceGroup --location $Location --output none

Write-Host "[2/4] Creating strict NSG (SSH restricted to $AdminIp/32; Honeypot 80, 2222, 2223 open)..."
az network nsg create --resource-group $ResourceGroup --name "nsg-$VmName" --location $Location --output none
az network nsg rule create --resource-group $ResourceGroup --nsg-name "nsg-$VmName" `
    --name "AllowAdminSSH" --priority 100 --access Allow --protocol Tcp `
    --source-address-prefixes "$AdminIp/32" --destination-port-ranges 22 --output none
az network nsg rule create --resource-group $ResourceGroup --nsg-name "nsg-$VmName" `
    --name "AllowHoneypotTraps" --priority 110 --access Allow --protocol Tcp `
    --source-address-prefixes Internet --destination-port-ranges 80 2222 2223 --output none

Write-Host "[3/4] Provisioning $VmName ($VmSize, Ubuntu 24.04 LTS, key-only SSH)..."
$vmJson = az vm create `
    --resource-group $ResourceGroup `
    --name $VmName `
    --location $Location `
    --image Ubuntu2404 `
    --size $VmSize `
    --admin-username $AdminUser `
    --ssh-key-values $SshPublicKeyPath `
    --nsg "nsg-$VmName" `
    --public-ip-sku Standard `
    --custom-data $CloudInit `
    --output json | ConvertFrom-Json

Write-Host "[4/4] Deployed successfully! Public IP: $($vmJson.publicIpAddress)"
$vmJson | ConvertTo-Json -Depth 4
