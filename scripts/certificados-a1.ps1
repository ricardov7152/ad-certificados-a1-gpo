#Requires -Version 5.1
<#
.SYNOPSIS
    Distribuicao automatica de certificados digitais A1 (PKCS#12) via GPO

.DESCRIPTION
    Executado como SYSTEM pela tarefa agendada "Certificados A1" (GPO).

    1. Sincroniza a pasta protegida do servidor de arquivos para um cache local que so SYSTEM
       e Administradores conseguem ler.
    2. Le mapeamento.json (quem pode o que) e senhas.json.
    3. Para cada usuario com sessao interativa aberta, impersona o usuario e:
         - importa como NAO EXPORTAVEL os certificados que os grupos AD dele autorizam;
         - remove versoes antigas (renovacao) e certificados que ele nao tem mais direito.

    O usuario nunca tem acesso ao .pfx nem a senha: os bytes sao lidos como SYSTEM
    e importados direto da memoria para o store dele.

.NOTES
    Log: C:\ProgramData\CertA1\Logs\certificados-a1.log
    Este arquivo nao contem segredos - pode ficar no NETLOGON.
#>
[CmdletBinding()]
param(
    [string]$Origem             = '\\FILESERVER\Certificados$',
    [string]$ServidorFS         = 'FILESERVER',
    [string]$CacheLocal         = 'C:\ProgramData\CertA1\Cache',
    [string]$LogDir             = 'C:\ProgramData\CertA1\Logs',
    [int]   $TimeoutRedeMs      = 3000,
    [int]   $AvisoVencimentoDias = 30
)

$ErrorActionPreference = 'Stop'
$script:LogFile   = Join-Path $LogDir 'certificados-a1.log'
$script:LogBuffer = New-Object System.Collections.Generic.List[string]
$script:Impersonando = $false

# ---------------------------------------------------------------- utilitarios

function Write-Log {
    param([string]$Msg, [ValidateSet('INFO','WARN','ERRO')][string]$Nivel = 'INFO')
    $linha = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Nivel, $Msg
    # Durante a impersonacao o usuario nao tem permissao no log: acumula e grava depois (Flush-Log).
    if ($script:Impersonando) { $script:LogBuffer.Add($linha); return }
    try {
        if (-not (Test-Path $LogDir)) { New-Item -Path $LogDir -ItemType Directory -Force | Out-Null }
        if ((Test-Path $script:LogFile) -and ((Get-Item $script:LogFile).Length -gt 2MB)) {
            Move-Item $script:LogFile "$($script:LogFile).old" -Force
        }
        Add-Content -Path $script:LogFile -Value $linha -Encoding UTF8
    } catch { }
    Write-Verbose $linha
}

function Flush-Log {
    foreach ($l in $script:LogBuffer) { try { Add-Content -Path $script:LogFile -Value $l -Encoding UTF8 } catch { } }
    $script:LogBuffer.Clear()
}

function Test-PortaTcp {
    param([string]$Servidor, [int]$Porta, [int]$TimeoutMs)
    $cli = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $cli.BeginConnect($Servidor, $Porta, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $cli.EndConnect($ar)
        return $true
    } catch { return $false } finally { $cli.Close() }
}

# API nativa para impersonar o usuario logado (exige SYSTEM / privilegio SeTcb)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CertA1Native {
    [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool ImpersonateLoggedOnUser(IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool RevertToSelf();
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool CloseHandle(IntPtr handle);
}
"@

# ---------------------------------------------------------------- etapa 1: cache

function Set-AclCache {
    if (-not (Test-Path $CacheLocal)) { New-Item -Path $CacheLocal -ItemType Directory -Force | Out-Null }
    # Remove heranca; libera so SYSTEM (S-1-5-18) e Administradores (S-1-5-32-544). SIDs = independente de idioma.
    & icacls.exe $CacheLocal /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}

function Sync-Cache {
    if (-not (Test-PortaTcp -Servidor $ServidorFS -Porta 445 -TimeoutMs $TimeoutRedeMs)) {
        Write-Log "Servidor de arquivos inacessivel (porta 445) - seguindo com o cache local existente." 'WARN'
        return
    }
    $rc = @($Origem, $CacheLocal, '/MIR', '/R:1', '/W:1', '/NP', '/NJH', '/NJS', '/NFL', '/NDL', '/XD', 'scripts')
    $p = Start-Process -FilePath robocopy.exe -ArgumentList $rc -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ge 8) { Write-Log "robocopy falhou (codigo $($p.ExitCode))." 'ERRO' }
    else                   { Write-Log "Cache sincronizado com o servidor de arquivos (robocopy codigo $($p.ExitCode))." }
}

# ---------------------------------------------------------------- etapa 2: catalogo

function Get-Catalogo {
    param($Mapa, $Senhas)
    $cat = @{}
    $arquivos = Get-ChildItem -Path $CacheLocal -File | Where-Object { $_.Extension -in '.pfx', '.p12' }
    foreach ($c in $Mapa.certificados) {
        $id = [string]$c.id
        $match = @($arquivos | Where-Object { $_.Name -like "*$id*" } | Sort-Object LastWriteTime -Descending)
        if ($match.Count -eq 0) { Write-Log "Nenhum .pfx/.p12 com '$id' no nome para $($c.nome)." 'WARN'; continue }
        if ($match.Count -gt 1) { Write-Log "Mais de um .pfx para $id - usando o mais recente: $($match[0].Name)" 'WARN' }
        $arq = $match[0]

        $prop = $Senhas.PSObject.Properties[$id]
        if (-not $prop -or [string]::IsNullOrWhiteSpace($prop.Value)) { Write-Log "Senha ausente em senhas.json para $id ($($c.nome))." 'WARN'; continue }
        $senha = [string]$prop.Value

        try {
            $bytes = [IO.File]::ReadAllBytes($arq.FullName)
            # Abre so para ler thumbprint/validade; chave nao e persistida.
            $tmp = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($bytes, $senha, 'DefaultKeySet')
            $diasRestantes = [int]($tmp.NotAfter - (Get-Date)).TotalDays
            if ($diasRestantes -lt 0)                       { Write-Log "$($c.nome) VENCIDO em $($tmp.NotAfter.ToString('dd/MM/yyyy')) - nao sera instalado." 'WARN' }
            elseif ($diasRestantes -le $AvisoVencimentoDias) { Write-Log "$($c.nome) vence em $diasRestantes dias ($($tmp.NotAfter.ToString('dd/MM/yyyy')))." 'WARN' }

            $cat[$id] = [pscustomobject]@{
                Id = $id; Nome = [string]$c.nome; Grupos = @($c.grupos); Exceto = @($c.exceto)
                Bytes = $bytes; Senha = $senha
                Thumbprint = $tmp.Thumbprint; NotAfter = $tmp.NotAfter
            }
            $tmp.Dispose()
        } catch {
            Write-Log "Falha ao abrir $($arq.Name): $($_.Exception.Message) (senha errada?)" 'ERRO'
        }
    }
    return $cat
}

# ---------------------------------------------------------------- etapa 3: usuarios

function Get-SessoesInterativas {
    $vistos = @{}
    $lista  = @()
    foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        if ($o.ReturnValue -ne 0) { continue }
        $chave = "$($o.Domain)\$($o.User)"
        if ($vistos.ContainsKey($chave)) { continue }
        $vistos[$chave] = $true
        $lista += [pscustomobject]@{ Usuario = $o.User; Dominio = $o.Domain; SessionId = [uint32]$p.SessionId }
    }
    return $lista
}

function Get-GruposAD {
    param([string]$Usuario)
    $ds = New-Object System.DirectoryServices.DirectorySearcher
    $ds.Filter = "(&(objectCategory=person)(sAMAccountName=$Usuario))"
    $ds.PropertiesToLoad.Add('distinguishedName') | Out-Null
    $r = $ds.FindOne()
    if (-not $r) { return $null }
    $de = $r.GetDirectoryEntry()
    $de.RefreshCache(@('tokenGroups'))        # inclui grupos aninhados
    $nomes = @()
    foreach ($b in $de.Properties['tokenGroups']) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($b, 0)
        try { $nomes += ($sid.Translate([System.Security.Principal.NTAccount]).Value -replace '^.*\\', '') } catch { }
    }
    return $nomes
}

function Invoke-ParaUsuario {
    param($Sessao, $Catalogo, $Mapa)
    $conta = "$($Sessao.Dominio)\$($Sessao.Usuario)"
    if ($Sessao.Dominio -ieq $env:COMPUTERNAME) { Write-Log "$conta e conta local - ignorado."; return }

    $grupos = Get-GruposAD -Usuario $Sessao.Usuario
    if ($null -eq $grupos) { Write-Log "$conta - nao foi possivel ler grupos no AD (DC inacessivel?) - pulando." 'WARN'; return }

    $acessoTotal = @($Mapa.grupos_acesso_total | Where-Object { $grupos -contains $_ }).Count -gt 0
    $autorizados = @($Catalogo.Values | Where-Object {
        $explicito = @($_.Grupos | Where-Object { $grupos -contains $_ }).Count -gt 0
        $excluido  = @($_.Exceto | Where-Object { $grupos -contains $_ }).Count -gt 0
        $explicito -or ($acessoTotal -and -not $excluido)
    })
    $thumbsAutorizados = @($autorizados | ForEach-Object { $_.Thumbprint })
    $thumbsGerenciados = @($Catalogo.Values | ForEach-Object { $_.Thumbprint })
    $idsGerenciados    = @($Catalogo.Keys)
    Write-Log "$conta - acesso total: $acessoTotal; certificados autorizados: $($autorizados.Count)."

    $tok = [IntPtr]::Zero
    if (-not [CertA1Native]::WTSQueryUserToken($Sessao.SessionId, [ref]$tok)) {
        Write-Log "$conta - WTSQueryUserToken falhou (sessao $($Sessao.SessionId), erro $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))." 'ERRO'
        return
    }
    try {
        if (-not [CertA1Native]::ImpersonateLoggedOnUser($tok)) { throw 'ImpersonateLoggedOnUser falhou.' }
        $script:Impersonando = $true

        $quem = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        if ($quem -notlike "*\$($Sessao.Usuario)") { throw "Impersonacao retornou '$quem' em vez de '$conta' - abortando por seguranca." }

        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
        $store.Open('ReadWrite')
        $instalados = @($store.Certificates)
        Write-Log "$conta - impersonado como '$quem'; $($instalados.Count) certificado(s) no store pessoal antes."

        $nRemovidos = 0; $nInstalados = 0; $nJaTinha = 0

        # Remocao: versoes antigas do mesmo CNPJ/CPF (renovacao) e certificados nao mais autorizados
        foreach ($c in $instalados) {
            $mesmoTitular = @($idsGerenciados | Where-Object { $c.Subject -match $_ }).Count -gt 0
            $gerenciado   = ($thumbsGerenciados -contains $c.Thumbprint) -or $mesmoTitular
            if ($gerenciado -and ($thumbsAutorizados -notcontains $c.Thumbprint)) {
                $store.Remove($c); $nRemovidos++
                Write-Log "$conta - REMOVIDO: $($c.Subject) [$($c.Thumbprint)]"
            }
        }

        # Instalacao: so o que falta, como NAO EXPORTAVEL (sem a flag Exportable)
        $thumbsInstalados = @($instalados | ForEach-Object { $_.Thumbprint })
        foreach ($cert in $autorizados) {
            if ($cert.NotAfter -lt (Get-Date))               { continue }                # vencido, ja logado no catalogo
            if ($thumbsInstalados -contains $cert.Thumbprint) { $nJaTinha++; continue }   # ja esta la
            $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'UserKeySet, PersistKeySet'
            $novo  = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cert.Bytes, $cert.Senha, $flags)
            $store.Add($novo); $nInstalados++
            Write-Log "$conta - INSTALADO: $($cert.Nome) [$($novo.Thumbprint)] valido ate $($cert.NotAfter.ToString('dd/MM/yyyy'))."
        }
        $store.Close()
        Write-Log "$conta - resumo: $nInstalados instalado(s), $nJaTinha ja existente(s), $nRemovidos removido(s)."
    } catch {
        Write-Log "$conta - erro: $($_.Exception.Message)" 'ERRO'
    } finally {
        [CertA1Native]::RevertToSelf() | Out-Null
        [CertA1Native]::CloseHandle($tok) | Out-Null
        $script:Impersonando = $false
        Flush-Log
    }
}

# ---------------------------------------------------------------- principal

try {
    Write-Log "===== Inicio | host $env:COMPUTERNAME | executando como $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) ====="
    Set-AclCache
    Sync-Cache

    $arqMapa   = Join-Path $CacheLocal 'mapeamento.json'
    $arqSenhas = Join-Path $CacheLocal 'senhas.json'
    if (-not (Test-Path $arqMapa))   { Write-Log 'mapeamento.json ausente no cache - nada a fazer.' 'ERRO'; exit 1 }
    if (-not (Test-Path $arqSenhas)) { Write-Log 'senhas.json ausente no cache - nada a fazer.'     'ERRO'; exit 1 }
    $mapa   = Get-Content $arqMapa   -Raw -Encoding UTF8 | ConvertFrom-Json
    $senhas = Get-Content $arqSenhas -Raw -Encoding UTF8 | ConvertFrom-Json

    $catalogo = Get-Catalogo -Mapa $mapa -Senhas $senhas
    Write-Log "Catalogo: $($catalogo.Count) de $(@($mapa.certificados).Count) certificados prontos."

    $sessoes = @(Get-SessoesInterativas)
    if ($sessoes.Count -eq 0) { Write-Log 'Nenhum usuario logado - fim.'; exit 0 }
    foreach ($s in $sessoes) { Invoke-ParaUsuario -Sessao $s -Catalogo $catalogo -Mapa $mapa }

    Write-Log '===== Fim ====='
    exit 0
} catch {
    Write-Log "Falha geral: $($_.Exception.Message)" 'ERRO'
    exit 1
}
