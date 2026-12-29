# Sentinela de Pacotes

Analisador e corretor seguro de dependências para projetos Node.js (NPM), Python (PyPI) e .NET (NuGet), consultando a base pública de vulnerabilidades [OSV](https://osv.dev) e classificando o risco com semáforo (verde / amarelo / vermelho / inconclusivo).

O **Sentinela de Pacotes** varre dependências de forma recursiva, consulta a OSV, sugere a versão segura, classifica a mudança (`patch`/`minor` vs. `major`), simula correções em *dry-run* e pode aplicar correções com travas de segurança. Gera relatório no terminal, JSON e HTML standalone (imprimível para PDF), além de expor um painel web local.

> Nome de exibição: **Sentinela de Pacotes**. O módulo Go e o binário `cmd/vigia` permanecem com o nome técnico atual para compatibilidade.

## O que o projeto faz

- **Varredura recursiva de dependências** a partir de uma pasta raiz, descobrindo projetos suportados e ignorando diretórios como `.git`, `node_modules`, `bin`, `obj`, `.vs`, `venv`, `.venv`, `Library` e `testdata`.
- **Inventário por ecossistema**:
  - **NPM**: `package-lock.json`
  - **PyPI**: `requirements.txt`
  - **NuGet**: `packages.lock.json` (dependências por framework, tipo `Direct`/`Transitive` e versão `resolved`); quando não há lock, lê `PackageReference` (`Include`/`Version`) dos `.csproj`, resolvendo referências sem `Version` pelo `Directory.Packages.props` mais próximo (Central Package Management).
- **Consulta à OSV** (`/v1/querybatch` e `/v1/vulns/{id}`) com cache em memória do cliente, sem chaves de API e sem enviar código-fonte.
- **Relatório de risco** com semáforo, total de vulnerabilidades, pacotes afetados, versão segura sugerida, comando de atualização e mitigação quando não há correção publicada.
- **Classificação da mudança** da correção: `patch`, `minor`, `major`, `desconhecida` ou `none` (usada pelo plano de correção para decidir o que é seguro aplicar por padrão).
- **Correção segura** (CLI e painel web): plano em dry-run, aplicação opcional, guarda Git, execução tipada sem shell, re-scan após aplicar e relatório comparativo antes/depois.

## Classificação do semáforo

| Semáforo     | Critério |
|--------------|----------|
| Verde        | 0 vulnerabilidades com pelo menos 1 pacote analisado |
| Amarelo      | 1 a 10 vulnerabilidades |
| Vermelho     | mais de 10 vulnerabilidades |
| Inconclusivo | 0 pacotes analisados (nunca gera verde sem inventário) |

## Correção segura (`vigia corrigir`)

O subcomando `corrigir` gera um plano e, por padrão, roda em **dry-run** (não altera arquivos). A aplicação real só ocorre com `-aplicar`.

```bash
# Dry-run (padrão): mostra o plano sem alterar nada
vigia corrigir -projeto ./caminho/do/projeto

# Aplicar correções seguras (patch/minor)
vigia corrigir -projeto ./caminho/do/projeto -aplicar

# Incluir correções major/0.x/desconhecidas (exige decisão explícita)
vigia corrigir -projeto ./caminho/do/projeto -aplicar -incluir-major

# Forçar aplicação mesmo com árvore Git suja/sem repo (use com cuidado)
vigia corrigir -projeto ./caminho/do/projeto -aplicar -forcar

# Corrigir recursivamente uma raiz (projeto a projeto)
vigia corrigir -projeto C:\seus-projetos -recursivo -aplicar

# Saídas estruturadas
vigia corrigir -projeto ./caminho/do/projeto -json
vigia corrigir -projeto ./caminho/do/projeto -aplicar -html relatorio-correcao.html
```

### Flags do `corrigir`

| Flag | Descrição |
|------|-----------|
| `-projeto <caminho>` | Caminho do projeto (ou pasta raiz com `-recursivo`). |
| `-aplicar` | Aplica as correções do plano. Sem esta flag, o modo é dry-run. |
| `-incluir-major` | Inclui no plano correções `major`, `0.x` ou de mudança desconhecida (potencialmente quebráveis). |
| `-forcar` | Ignora a trava de árvore Git suja/ausente ao aplicar. |
| `-recursivo` | Varre recursivamente a raiz e corrige projeto a projeto. |
| `-json` | Imprime o plano (dry-run) ou o comparativo (após aplicar) em JSON. |
| `-html <arquivo>` | Grava relatório HTML standalone do comparativo de correção. |

### Travas de segurança

- **Dry-run por padrão**: sem `-aplicar`, nada é executado nem alterado.
- **Guarda Git**: ao aplicar, bloqueia se a árvore Git estiver suja ou se não houver repositório Git (pode ser sobrescrita conscientemente com `-forcar`).
- **Execução tipada sem shell**: comandos de correção são executados com `exec.CommandContext` (binário + argumentos), sem interpolação em shell.
- **Reescrita segura de `requirements.txt` (PyPI)**: atualiza apenas dependências pinadas simples (`==`) cujo nome corresponde ao pacote alvo, preservando comentários/linhas não relacionadas; não reescreve formatos ambíguos.
- **Re-scan reusando cliente OSV**: após aplicar, o projeto é reanalisado reutilizando o mesmo cliente OSV (cache em memória) para montar o comparativo antes/depois.
- **Correções major/0.x/desconhecidas** ficam fora do plano padrão e só entram com `-incluir-major`.

## Painel web local

O flag `-web` sobe um servidor HTTP **somente em `127.0.0.1:8770`** (loopback, sem exposição na rede) com uma página única embutida no binário (`go:embed`). Usa apenas biblioteca padrão do Go, sem CDN e sem segredos.

```bash
vigia -web
# abra no navegador: http://127.0.0.1:8770
```

### O que o painel oferece

- **Varredura recursiva** da pasta raiz informada, com progresso real (projetos analisados/total e projeto atual).
- **Semáforo geral** e cards de totais (projetos, pacotes, pacotes vulneráveis, vulnerabilidades, reparos com versão segura).
- **Lista de projetos** expandível com detalhes por pacote (severidade, versão atual, versão segura, comando copiável, mitigação quando não há correção).
- **Legendas/ajuda** nos controles (o que cada campo/opção faz).
- **Exportação da varredura**: botão para abrir HTML standalone (imprimível/salvável em PDF) e download do JSON.
- **Painel de correção** (plano/aplicar) com os mesmos campos do CLI: projeto/raiz, recursivo, incluir major, forçar com Git sujo; exibe plano/ações e comparativo antes/depois.
- **Modal individual "Corrigir este projeto"** em cada card de projeto, pré-preenchendo o caminho do projeto para dry-run/aplicação focada.
- **Seletor de pastas lazy nativo em Go** (botão "Procurar pasta"): navegação por unidades/pastas sob demanda, com busca/filtro local e suporte a caminho manual.
  - Endpoints: `GET /api/fs/unidades` e `GET /api/fs/listar?caminho=...&ocultas=0|1`.
  - Rápido no Windows (enumeração de unidades via Win32) e multiplataforma em Linux/macOS.
  - Lista apenas diretórios, marca pastas com manifestos conhecidos/Git e não vaza erros internos.

### API local (usada pelo painel)

```bash
# análise de um projeto (síncrono)
curl -s -X POST http://127.0.0.1:8770/api/analise \
  -H "Content-Type: application/json" \
  -d '{"caminho":"/caminho/do/projeto"}'

# varredura recursiva assíncrona (retorna 202 com id)
curl -s -X POST http://127.0.0.1:8770/api/varrer \
  -H "Content-Type: application/json" \
  -d '{"caminho":"C:\\seus-projetos"}'

# progresso/resultado e exportação
curl -s http://127.0.0.1:8770/api/varrer/<id>
curl -s -OJ http://127.0.0.1:8770/api/varrer/<id>/json
curl -s http://127.0.0.1:8770/api/varrer/<id>/html

# seletor de pastas (lazy)
curl -s http://127.0.0.1:8770/api/fs/unidades
curl -s "http://127.0.0.1:8770/api/fs/listar?caminho=C:\\seus-projetos&ocultas=0"
```

## Varredura recursiva e agrupamento

A partir de uma pasta raiz, o Sentinela de Pacotes percorre a árvore recursivamente e ignora os diretórios `.git`, `node_modules`, `bin`, `obj`, `.vs`, `venv`, `.venv`, `Library` e `testdata` em qualquer nível. São detectados os manifestos suportados:

- `package-lock.json` (NPM)
- `requirements.txt` (PyPI)
- `packages.lock.json` (NuGet)
- `*.csproj` (NuGet) e `Directory.Packages.props` (Central Package Management)

O resultado é **agrupado por pasta de projeto**: manifestos na mesma pasta formam um único projeto; arquivos `.csproj` aninhados são agrupados na pasta do `Directory.Packages.props` mais próximo. Cada projeto lista manifestos e ecossistemas. Falhas em um projeto não interrompem os demais: ele fica com semáforo `erro` e a mensagem registrada.

## Sugestões de reparo e severidade

Para cada pacote vulnerável o relatório mostra:

- **Versão atual**
- **Versão segura sugerida** (extraída de `affected[].ranges[].events[].fixed` quando existe correção publicada)
- **Comando de atualização** conforme o ecossistema:
  - NPM: `npm install pacote@versao`
  - PyPI: `pip install pacote==versao`
  - NuGet: `dotnet add package Pacote --version versao`
- **Sem correção publicada** (`sem_correcao_publicada: true`) com mitigação genérica quando a OSV não informa versão corrigida

Quando um pacote tem várias vulnerabilidades, a versão segura sugerida é a maior entre as versões corrigidas necessárias para resolver todas elas. A ordenação considera severidade/CVSS da OSV (CVSS v2/v3/v4) e, como fallback, `database_specific.severity`.

## Arquitetura

```
vigia-supply-chain/
├── cmd/vigia/
│   └── main.go          # CLI: -projeto, -json, -recursivo, -html, -web e subcomando corrigir
├── internal/analise/
│   ├── analise.go       # orquestração (inventário + OSV + relatório)
│   └── varredura.go     # varredura recursiva, agrupamento, totais e progresso
├── internal/corrigir/
│   ├── corrigir.go      # plano de correção e classificação da mudança
│   ├── executar.go      # aplicação segura (guarda Git, exec tipado, reescrita requirements)
│   ├── comparar.go      # comparativo antes/depois
│   └── html.go          # relatório HTML de correção
├── internal/descoberta/
│   └── descoberta.go    # descoberta recursiva, ignores e agrupamento por pasta
├── internal/exportacao/
│   └── exportacao.go    # HTML standalone da varredura e JSON
├── internal/web/
│   ├── web.go           # servidor local 127.0.0.1:8770, rotas e API JSON
│   ├── index.html       # página única embutida (go:embed)
│   ├── fs.go            # seletor de pastas lazy (API/contratos)
│   ├── fs_windows.go    # enumeração rápida de unidades no Windows (Win32)
│   └── fs_other.go      # fallback multiplataforma (Linux/macOS)
├── internal/inventario/
│   └── inventario.go    # package-lock.json, requirements.txt, NuGet (.csproj + CPM)
├── internal/osv/
│   ├── osv.go           # cliente OSV (querybatch + vulns) com cache em memória
│   ├── reparo.go        # extração de versão corrigida (fixed)
│   └── severidade.go    # severidade/CVSS
├── internal/relatorio/
│   └── relatorio.go     # semáforo, reparos, ordenação, terminal e JSON
└── internal/versao/
    ├── versao.go        # comparação de versões (semver/PEP 440)
    └── mudanca.go       # classificação patch/minor/major/desconhecida
```

## Como executar

```bash
# Build
go build ./cmd/vigia

# Analisar um projeto (terminal)
vigia -projeto ./caminho/do/projeto

# Analisar um projeto (JSON)
vigia -projeto ./caminho/do/projeto -json

# Varredura recursiva de uma pasta raiz
vigia -projeto C:\seus-projetos -recursivo

# Varredura recursiva em JSON ou HTML standalone
vigia -projeto C:\seus-projetos -recursivo -json
vigia -projeto C:\seus-projetos -recursivo -html relatorio.html

# Correção segura (dry-run / aplicar)
vigia corrigir -projeto ./caminho/do/projeto
vigia corrigir -projeto ./caminho/do/projeto -aplicar

# Painel web local
vigia -web

# Testes
go test ./...

# Vet
go vet ./...
```

Não há segredos nem chaves de API necessários. A API OSV é pública e gratuita.

## Roadmap

- [x] Inventário NPM/PyPI/NuGet (`package-lock.json`, `requirements.txt`, `packages.lock.json`, `.csproj`, CPM)
- [x] Consulta OSV com cache em memória e extração de versão corrigida/severidade
- [x] Semáforo (verde/amarelo/vermelho/inconclusivo)
- [x] Sugestões de reparo e ordenação por severidade
- [x] Varredura recursiva agrupada por projeto com progresso
- [x] Exportação HTML standalone (imprimível para PDF) e JSON
- [x] Painel web local (`-web` em `127.0.0.1:8770`)
- [x] Subcomando `corrigir` com dry-run por padrão, guarda Git, execução tipada sem shell, re-scan e comparativo
- [x] Correção segura para `requirements.txt` pinado simples (PyPI)
- [x] Modal "Corrigir este projeto" no painel e seletor de pastas lazy nativo (Win32 rápido / multiplataforma)
- [ ] Flag `-saida` para gravar relatório em arquivo no modo de análise simples
- [ ] Suporte a `package.json`, `Pipfile.lock` e `poetry.lock`
- [ ] Cache local persistente de consultas OSV
- [ ] CI/CD (falhar no semáforo vermelho)
- [ ] Integração com SBOM (CycloneDX / SPDX)
