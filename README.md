# Distribuição automática de certificados digitais A1 via GPO e Active Directory

Automação em PowerShell para distribuir certificados digitais **A1 (PKCS#12 - `.pfx` / `.p12`)** para usuários de um domínio Active Directory, com controle de acesso por grupo, instalação **não exportável** e sem que o usuário final tenha acesso ao arquivo ou à senha do certificado.

Desenvolvida e validada em produção em ambiente corporativo real (Windows Server 2016 / Windows 10 e 11), substituindo um processo 100% manual de instalação máquina a máquina. Todos os nomes de servidores, domínios, grupos, CNPJs e hosts mostrados aqui são fictícios.

> **Caso de uso típico (Brasil):** empresas com múltiplos CNPJs que utilizam e-CNPJ e e-CPF A1 para emissão/consulta de NF-e, download de CT-e e acesso a portais governamentais (e-CAC, SEFAZ etc.). A mesma arquitetura atende qualquer cenário em que certificados PKCS#12 precisem ir direto para o repositório pessoal do Windows apenas dos usuários autorizados.

---

## Sumário

1. [O problema](#1-o-problema)
2. [A solução](#2-a-solução)
3. [Tecnologias](#3-tecnologias)
4. [Arquitetura e componentes](#4-arquitetura-e-componentes)
5. [Estrutura do repositório](#5-estrutura-do-repositório)
6. [Instalação passo a passo](#6-instalação-passo-a-passo)
7. [Arquivos de configuração](#7-arquivos-de-configuração)
8. [Resultado](#8-resultado)
9. [Operação e manutenção](#9-operação-e-manutenção)
10. [Diagnóstico de problemas](#10-diagnóstico-de-problemas)
11. [Lições aprendidas](#11-lições-aprendidas)
12. [Riscos e limitações](#12-riscos-e-limitações)
13. [Licença e autor](#13-licença-e-autor)

---

## 1. O problema

### Processo manual

Para cada usuário que precisava de um certificado, a rotina da equipe de TI era:

1. Copiar o arquivo `.pfx` para a estação do usuário;
2. Importar com `certutil`, marcando como não exportável;
3. Digitar a senha do certificado manualmente;
4. Apagar o arquivo com `Shift+Delete`.

Esse procedimento era feito máquina por máquina, presencialmente ou por acesso remoto, e **repetido do zero a cada renovação anual** de cada certificado.

### Impactos

| Impacto | Descrição |
|---|---|
| Tempo de TI | Dezenas de instalações manuais a cada ciclo de renovação |
| Indisponibilidade | Certificado vencido em alguma estação esquecida deixava o usuário parado |
| Sem controle de acesso | Falta de rastreio de quem tinha o quê; certificados de outras unidades instalados onde não deveriam |
| Sem revogação automática | Quem mudava de setor ou saía do grupo continuava com o certificado no perfil |
| Dependência de pessoas | Processo repetitivo e sem documentação centralizada |

---

## 2. A solução

### Requisitos definidos

- Certificado disponível no repositório pessoal do Windows (`Cert:\CurrentUser\My`), funcionando normalmente em navegadores, sistemas ERP e portais fiscais.
- Certificado **não exportável**: o usuário não consegue extrair a chave privada.
- O usuário **nunca** tem acesso ao arquivo `.pfx` nem à senha.
- Acesso controlado por **grupos do Active Directory**: cada grupo recebe somente os certificados autorizados.
- Renovação, inclusão e remoção sem precisar acessar a máquina do usuário.

### Como funciona

```text
Servidor de arquivos (pasta protegida)      Estação do usuário
┌──────────────────────────────┐            ┌─────────────────────────────────────────┐
│ *.pfx / *.p12                │  SMB/445   │ Tarefa agendada (SYSTEM), criada via GPO │
│ mapeamento.json              │ ─────────► │ 1. Sincroniza cache local (robocopy)     │
│ senhas.json                  │            │ 2. Lê mapeamento + senhas                │
└──────────────────────────────┘            │ 3. Descobre quem está logado             │
                                            │ 4. Consulta grupos do usuário no AD      │
Controlador de domínio (NETLOGON)           │ 5. Impersona o usuário e:                │
┌──────────────────────────────┐            │    • instala o que falta (não export.)   │
│ certificados-a1.ps1          │ ─────────► │    • remove o que não é mais permitido   │
└──────────────────────────────┘            │ 6. Grava log                             │
                                            └─────────────────────────────────────────┘
```

### Por que tarefa agendada como SYSTEM e não script de logon?

Um script de logon roda no contexto do usuário logado, que **não tem permissão** na pasta onde ficam os certificados e as senhas.

Rodando como `SYSTEM`, a estação se autentica no servidor de arquivos usando a **conta de computador do domínio** (via Kerberos, sem senha hardcoded no código), lê os bytes dos `.pfx` para a memória e só então **impersona o usuário logado** (`WTSQueryUserToken` + `ImpersonateLoggedOnUser`) para gravar diretamente no `CurrentUser\My`. O arquivo `.pfx` e o `senhas.json` nunca vão para nenhuma pasta acessível pelo usuário.

Alternativas avaliadas e descartadas:

| Alternativa | Motivo do descarte |
|---|---|
| Auto-enrollment nativo do AD | Só cobre certificados emitidos por CA interna, não certificados de ACs externas (ICP-Brasil etc.) |
| Script de logon com senha no código | A senha ficaria no SYSVOL, legível por qualquer usuário autenticado no domínio |
| API/serviço web dedicado | Exigiria infraestrutura extra e autenticação Kerberos/SPN; complexo demais para ~20 certificados |
| Pasta de rede com os `.pfx` | Exporia os arquivos e exigiria compartilhar a senha com quem fosse importar |

### Gatilhos da tarefa agendada

| Gatilho | Objetivo |
|---|---|
| Na inicialização (atraso de 2 min) | Cobrir máquinas ligadas fora do horário ou após manutenção |
| No logon de qualquer usuário (atraso de 1 min) | Aplicar rapidamente quando o usuário entra na estação |
| Repetição a cada 1 hora | Propagar renovações e mudanças de grupo no AD sem depender de novo logon |

---

## 3. Tecnologias

| Tecnologia | Papel na solução |
|---|---|
| Active Directory (AD DS) | Grupos definem o acesso (`tokenGroups`, incluindo aninhamento); conta de computador autentica no servidor de arquivos |
| GPO (Preferências › Tarefas Agendadas) | Cria e mantém a tarefa agendada nas OUs de computadores |
| NETLOGON / SYSVOL | Distribui o script PowerShell (que não guarda nenhum segredo) |
| Compartilhamento SMB oculto (`$`) | Armazena `.pfx/.p12`, `mapeamento.json` e `senhas.json` com ACL restrita |
| PowerShell 5.1 | Script principal sem dependências de módulos externos |
| `robocopy` | Espelhamento incremental para o cache local (`C:\ProgramData\CertA1\Cache`) |
| Win32 API (`wtsapi32`, `advapi32`) | Impersonação da sessão interativa do usuário a partir do `SYSTEM` |
| .NET `X509Store` / `X509Certificate2` | Importação direta da memória sem a flag `Exportable` |
| JSON | Regras de mapeamento e tabela de senhas |

---

## 4. Arquitetura e componentes

| Componente | Local | Observação |
|---|---|---|
| Pasta protegida | `D:\Certificados` no **FILESERVER** | Armazena `*.pfx`/`*.p12`, `mapeamento.json` e `senhas.json` |
| Compartilhamento | `\\FILESERVER\Certificados$` | Oculto; permissões de compartilhamento **e** NTFS travadas |
| Script | `\\dominio.local\NETLOGON\Certificados\certificados-a1.ps1` | Caminho físico no DC: `C:\Windows\SYSVOL\sysvol\<dominio>\scripts\Certificados\` |
| GPO | `GPO-Certificados-A1` | Vinculada nas OUs de **computadores** |
| Tarefa agendada | `Certificados A1` | Executa como `NT AUTHORITY\SYSTEM` com privilégios mais altos |
| Cache local | `C:\ProgramData\CertA1\Cache` | ACL forçada via SID para `SYSTEM` e `Administradores` |
| Log | `C:\ProgramData\CertA1\Logs\certificados-a1.log` | Rotação automática ao passar de 2 MB |
| Conta de serviço | `svc_certificados` | Usada apenas pela TI para manter a pasta no File Server |

### Permissões da pasta protegida (Compartilhamento **e** NTFS)

| Entidade | Permissão | Motivo |
|---|---|---|
| `SYSTEM` | Controle total | Escrita local e manutenção pelo SO |
| `Domain Admins` | Controle total | Administração pela equipe de TI |
| `svc_certificados` | Controle total | Conta dedicada para upload e renovação |
| `Domain Computers` | **Leitura** | As estações (como `SYSTEM`) sincronizam o cache |
| Qualquer outro usuário | **Nenhuma** | Usuário final nunca enxerga a pasta |

> **Alternativa mais restrita:** se não quiser liberar leitura para todas as máquinas em `Domain Computers`, crie um grupo de segurança específico só com os computadores que utilizam certificados.

---

## 5. Estrutura do repositório

```text
ad-certificados-a1-gpo/
├── README.md                        # Documentação completa, implantação e lições aprendidas
├── LICENSE                          # Licença MIT
├── .gitignore                       # Bloqueia *.pfx, *.p12, senhas.json, mapeamento.json e logs
├── scripts/
│   └── certificados-a1.ps1          # Script principal (PowerShell 5.1, executado via GPO como SYSTEM)
└── config/
    ├── mapeamento.example.json      # Modelo de regra de acesso por grupo do AD
    └── senhas.example.json          # Modelo de arquivo de senhas (nunca versionar o real)
```

---

## 6. Instalação passo a passo

### 6.1 Servidor de arquivos

1. Crie a pasta (ex.: `D:\Certificados`) e compartilhe como `Certificados$`.
2. Em **Segurança › Avançadas**, desabilite a herança e **remova** todas as permissões herdadas.
3. Aplique apenas as permissões da tabela da seção 4.
4. Em **Compartilhamento Avançado › Permissões**, remova `Todos` e aplique as mesmas entidades. O Windows aplica a combinação mais restritiva entre NTFS e compartilhamento, então deixar `Todos: Leitura` aberta é um risco desnecessário.
5. Coloque os arquivos `.pfx`/`.p12` na pasta. **O nome de cada arquivo deve conter o identificador** (CNPJ/CPF sem pontuação ou outro ID único) usado no campo `id` do `mapeamento.json`.

### 6.2 Active Directory

1. Crie uma OU técnica (ex.: `TI - Automacoes`) para a conta de serviço.
2. Crie o usuário `svc_certificados` (senha nunca expira, usuário não pode alterar a senha).
3. Defina os grupos de acesso. Você pode reutilizar grupos de departamento ou criar grupos dedicados (`CERT_*`). Grupos dedicados dão mais controle (ver seção [Riscos e limitações](#12-riscos-e-limitações)).
4. **Confira se as estações estão dentro de OUs**, e não no container padrão `CN=Computers` (GPO vinculada a OU não se aplica lá). Veja o item [11.2](#112-máquinas-no-container-computers-não-recebem-gpo-de-ou).

### 6.3 Script no NETLOGON

Copie [`scripts/certificados-a1.ps1`](scripts/certificados-a1.ps1) para `C:\Windows\SYSVOL\sysvol\<dominio>\scripts\Certificados\` no controlador de domínio e ajuste os parâmetros no topo do script (`$Origem` e `$ServidorFS`) ou informe via argumento na tarefa agendada.

> **Atenção:** nunca coloque arquivos `.pfx`, `.p12` ou `senhas.json` dentro do SYSVOL/NETLOGON. Essa pasta é legível por todo usuário autenticado no domínio.

### 6.4 GPO (Preferência de Tarefa Agendada)

1. Abra o GPMC e crie a GPO `GPO-Certificados-A1`.
2. Edite em *Configuração do Computador › Preferências › Configurações do Painel de Controle › Tarefas Agendadas* › Novo › **Tarefa Agendada (Pelo menos Windows 7)**.
3. **Geral:** Ação `Atualizar`; nome `Certificados A1`; conta `SYSTEM`; marcar "Executar estando o usuário conectado ou não" e "Executar com privilégios mais altos".
4. **Disparadores:** na inicialização (atraso 2 min); no logon de qualquer usuário (atraso 1 min); diariamente com repetição a cada 1 hora.
5. **Ações:** `powershell.exe` com os argumentos:
   ```text
   -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "\\<dominio>\NETLOGON\Certificados\certificados-a1.ps1"
   ```
6. **Condições:** desmarcar restrições de energia (para não falhar em notebooks na bateria). **Configurações:** parar tarefa se rodar por mais de 10 min; não iniciar nova instância se já estiver em execução; permitir execução sob demanda.
7. **Corrija o XML da GPO** caso o servidor esteja em português (bug documentado no item [11.1](#111-editor-de-gpo-em-idioma-não-inglês-grava-a-conta-errada)).
8. Vincule a GPO nas OUs onde ficam os **computadores**.

### 6.5 Validação em estação de teste

Com um usuário comum logado na estação:

```powershell
gpupdate /force
gpresult /r /scope:computer          # GPO-Certificados-A1 deve aparecer aplicada
Start-ScheduledTask -TaskName "Certificados A1"
Start-Sleep 20
Get-Content C:\ProgramData\CertA1\Logs\certificados-a1.log -Tail 30
```

Na sessão do usuário, abra `certmgr.msc › Pessoal › Certificados`. Ao tentar exportar algum certificado instalado pelo script, a opção **"Sim, exportar a chave privada"** deve estar desabilitada.

---

## 7. Arquivos de configuração

Os modelos prontos estão na pasta [`config/`](config/).

### `mapeamento.json`

Veja o modelo completo em [`config/mapeamento.example.json`](config/mapeamento.example.json):

```json
{
  "grupos_acesso_total": ["GRP-CERT-TODOS"],
  "certificados": [
    { "id": "11111111000111", "nome": "01 - Empresa Matriz",   "unidade": "MTZ", "grupos": ["GRP-FATURAMENTO", "GRP-FISCAL"] },
    { "id": "22222222000122", "nome": "02 - Empresa Filial A", "unidade": "FIL", "grupos": ["GRP-FILIAL-A"] },
    { "id": "33333333000133", "nome": "03 - Holding",          "unidade": "MTZ", "grupos": [] },
    { "id": "44444444444",    "nome": "Diretor (e-CPF)",       "unidade": "MTZ", "grupos": ["GRP-DIRETORIA"], "exceto": ["GRP-CERT-TODOS"] }
  ]
}
```

| Campo | Descrição |
|---|---|
| `grupos_acesso_total` | Grupos que recebem **todos** os certificados da lista |
| `id` | Identificador presente no **nome do arquivo** `.pfx` e no `Subject` do certificado (CNPJ/CPF sem pontuação). Permite renovar o arquivo sem mexer no JSON |
| `nome` | Rótulo amigável exibido nos logs |
| `grupos` | Grupos autorizados a receber esse certificado. `[]` significa apenas acesso total |
| `exceto` | Grupos de acesso total que **não** devem receber este certificado (se um grupo estiver em `grupos`, ele prevalece sobre `exceto`) |

Regra aplicada pelo script: `autorizado = (usuário ∈ grupos) OU (usuário ∈ grupos_acesso_total E usuário ∉ exceto)`. Grupos aninhados também funcionam via leitura de `tokenGroups`.

### `senhas.json`

Veja o modelo em [`config/senhas.example.json`](config/senhas.example.json):

```json
{
  "11111111000111": "senha-do-certificado-01",
  "22222222000122": "senha-do-certificado-02"
}
```

Fica **exclusivamente** na pasta protegida do File Server. Nunca sobe para Git nem para o SYSVOL.

---

## 8. Resultado

Trecho de log real obtido em produção (com nomes anonimizados):

```text
[INFO] ===== Inicio | host WS-0003 | executando como NT AUTHORITY\SYSTEM =====
[INFO] Cache sincronizado com o servidor de arquivos (robocopy codigo 0).
[INFO] Catalogo: 18 de 18 certificados prontos.
[INFO] DOMINIO\usuario - acesso total: True; certificados autorizados: 17.
[INFO] DOMINIO\usuario - impersonado como 'DOMINIO\usuario'; 4 certificado(s) no store pessoal antes.
[INFO] DOMINIO\usuario - INSTALADO: 03 - Holding [7999...6198] valido ate 10/07/2027.
... (13 linhas INSTALADO)
[INFO] DOMINIO\usuario - resumo: 13 instalado(s), 4 ja existente(s), 0 removido(s).
[INFO] ===== Fim =====
```

Cenários validados no piloto:

| Cenário | Resultado |
|---|---|
| Usuário em grupo de acesso total | 17 instalados; certificado marcado com `exceto` ficou de fora |
| Usuário movido para grupo parcial | 13 removidos automaticamente, 4 mantidos |
| Usuário devolvido ao acesso total | 13 reinstalados automaticamente |
| Tentativa de exportar chave privada | Bloqueada pelo Windows |
| Renovação anual (troca do `.pfx`) | Certificado antigo removido pelo `id` no Subject, novo instalado |

Comparativo operacional:

| Indicador | Antes | Depois |
|---|---|---|
| Instalação inicial | Manual, máquina a máquina | Automática, em até 1 hora |
| Renovação anual | Visita ou acesso remoto em todas as estações | Trocar 1 arquivo na pasta do servidor |
| Liberação para novo colaborador | Atendimento manual do suporte | Incluir usuário no grupo do AD |
| Revogação de acesso | Praticamente inexistente | Automática ao sair do grupo |
| Auditoria e rastreio | Nenhum controle | Log local por estação com thumbprint e validade |
| Exposição de `.pfx` e senha | Temporária no computador do usuário | Zero exposição |

---

## 9. Operação e manutenção

Toda a rotina administrativa fica centralizada no File Server e no Active Directory, sem acesso às estações:

| Cenário | Procedimento |
|---|---|
| **Renovar certificado** | Remover o `.pfx` antigo e salvar o novo (mantendo o `id` no nome). Se a senha mudou, atualizar `senhas.json`. O `mapeamento.json` continua igual |
| **Alterar senha** | Editar `senhas.json`. Senha incorreta aparece no log como `Falha ao abrir ... (senha errada?)` |
| **Novo certificado / CNPJ** | Subir o `.pfx`, adicionar no `senhas.json` e registrar no `mapeamento.json`. Sempre validar a sintaxe JSON antes de salvar |
| **Dar acesso a usuário** | Adicionar no grupo correspondente do AD |
| **Remover acesso** | Retirar do grupo; o script remove da máquina na próxima execução |
| **Nova estação no domínio** | Mover de `CN=Computers` para a OU correta e rodar `gpupdate /force` |
| **Atualizar o script** | Editar no NETLOGON mantendo cópia `.bak` e testar via `Start-ScheduledTask` em máquina piloto |
| **Alterar a tarefa na GPO** | Após salvar no GPMC, reaplicar a correção de conta no XML (item 11.1) |

O script registra alerta no log com 30 dias de antecedência (`vence em N dias`) e ignora automaticamente certificados já vencidos.

---

## 10. Diagnóstico de problemas

Sempre comece analisando `C:\ProgramData\CertA1\Logs\certificados-a1.log`.

| Sintoma | Causa provável | O que fazer |
|---|---|---|
| Tarefa não aparece no Agendador | Máquina fora da OU ou GPO não aplicou | Rodar `gpresult /r /scope:computer`, mover para a OU e rodar `gpupdate /force` |
| `gpresult /h` mostra erro `0x80070534` na tarefa | Conta salva localizada como `AUTORIDADE NT\System` | Corrigir o XML da GPO (item 11.1) |
| `Servidor de arquivos inacessivel (porta 445)` | Sem rede, VPN desconectada ou firewall | Conferir conectividade; enquanto isso o script segue usando o cache local |
| `robocopy falhou (codigo 16)` | Falta permissão na pasta | Conferir `Domain Computers: Leitura` no compartilhamento **e** no NTFS |
| `Nenhum .pfx/.p12 com 'X' no nome` | Nome do arquivo sem o `id` ou `id` errado | Renomear o arquivo ou corrigir o `mapeamento.json` |
| `Falha ao abrir ... (senha errada?)` | Senha errada ou faltando | Conferir chave e valor no `senhas.json` |
| `Catalogo: N de M` com `N < M` | Algum arquivo ou senha falhou na carga | Olhar as linhas `WARN` / `ERRO` logo acima no log |
| `nao foi possivel ler grupos no AD` | DC inacessível ou conta local | Conferir DNS/VPN; contas locais são ignoradas propositalmente |
| `mapeamento.json ausente` | Não sincronizou ou JSON inválido | Validar sintaxe do JSON e confirmar presença na pasta do servidor |
| Certificado sumiu da estação | Usuário saiu do grupo ou certificado foi renovado | Conferir linha `REMOVIDO` no log da máquina |

Para gerar relatório completo da GPO aplicada na estação:

```powershell
gpresult /h C:\gp.html /scope:computer /f
```

---

## 11. Lições aprendidas

Problemas reais encontrados durante a implantação em produção que podem economizar horas de troubleshooting.

### 11.1 Editor de GPO em idioma não inglês grava a conta errada

Em Windows Server em português, a preferência de tarefa agendada salva a conta como `AUTORIDADE NT\System` — um nome híbrido que as estações não resolvem. A tarefa falha silenciosamente com erro `0x80070534` ("não foi possível mapear o nome da conta para um SID") e o erro só aparece ao gerar `gpresult /h`.

**Como corrigir:** edite o XML da GPO no SYSVOL e substitua todas as ocorrências por `NT AUTHORITY\SYSTEM` (ou pelo SID `S-1-5-18`):

```text
C:\Windows\SYSVOL\sysvol\<dominio>\Policies\{GUID-DA-GPO}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml
```

> Faça qualquer alteração no GPMC **antes** de ajustar o XML, porque salvar pelo console reescreve o XML e incrementa a versão da GPO para as estações puxarem a mudança.

### 11.2 Máquinas no container `Computers` não recebem GPO de OU

Toda estação recém-ingressada no domínio cai em `CN=Computers`, que não é uma OU, então GPOs vinculadas a OUs não chegam até lá. No ambiente original várias máquinas estavam nesse container. Mover para a OU correta e padronizar no checklist de ingresso resolveu na hora.

### 11.3 Log ficava cego durante a impersonação

Enquanto o script impersona o usuário logado, o processo perde permissão de gravar no arquivo de log (criado pelo `SYSTEM` em `ProgramData`). Antes de tratar isso, todas as linhas de `INSTALADO`, `REMOVIDO` e eventuais erros sumiam em silêncio. A solução foi acumular as linhas em buffer na memória e descarregar tudo (`Flush-Log`) logo após `RevertToSelf()`.

### 11.4 Permissão de compartilhamento é diferente de permissão NTFS

São duas camadas independentes. O compartilhamento vem por padrão com `Todos: Leitura` aberta, e a segurança dependia só do NTFS. Travar as duas camadas garante defesa em profundidade mesmo se alguém mexer nas permissões no futuro.

### 11.5 `Test-Path` retorna `False` para acesso negado

Em caminhos UNC, `Test-Path` devolve `False` tanto quando o caminho não existe quanto quando falta permissão, sem detalhar o motivo. Em testes manuais com conta local isso mascarou o erro real. Usar `Get-Item` ou `net use` entrega a mensagem correta do Windows.

### 11.6 `.pfx` nunca deve ir para o NETLOGON

Durante os primeiros testes, os arquivos chegaram a ficar próximos à pasta do script no SYSVOL, que por padrão é legível por todo o domínio. A regra clara ficou: script sem segredos no NETLOGON; `.pfx` e `senhas.json` exclusivamente no compartilhamento protegido.

### 11.7 Aceitar `.pfx` e `.p12` juntos

São o mesmo padrão PKCS#12, mas certificadoras diferentes entregam com extensões diferentes. Tratar as duas extensões evita ajuste manual na hora de renovar.

---

## 12. Riscos e limitações

| Ponto de atenção | Cenário | Mitigação |
|---|---|---|
| Leitura por `Domain Computers` | Qualquer máquina do domínio, como `SYSTEM`, acessa os `.pfx` e `senhas.json` | Usuários finais **não podem** ser administradores locais. Para maior restrição, usar grupo específico de máquinas |
| Senha em memória | Existe na memória do processo `SYSTEM` apenas durante a leitura/importação | Risco residual baixo sem privilégio administrativo local |
| Uso de grupos departamentais | Alguém adicionado ao setor por outro motivo herdaria o certificado | Preferir grupos dedicados (`CERT_*`) e revisar membros periodicamente |
| Filiais via VPN | Primeira instalação exige conectividade com servidor de arquivos e DC | Depois de instalado, o certificado funciona offline; renovações aplicam assim que a VPN conectar |
| Usuário desligado que não loga mais | Certificado permanece no perfil local antigo | Incluir limpeza de perfil ou reimage no checklist de desligamento |

---

## 13. Licença e autor

Distribuído sob a licença **MIT** (veja o arquivo [`LICENSE`](LICENSE)). Use por sua conta e risco e sempre valide em máquina piloto antes de aplicar em produção.

**Ricardo Gabriel Bertollo**  
Analista de TI Pleno | Infraestrutura, Active Directory, Redes, Segurança & Automação  
- E-mail: ricardo_bertollo@hotmail.com
