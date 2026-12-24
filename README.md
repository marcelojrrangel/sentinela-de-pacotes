# Vigia Supply Chain

Analisador de cadeia de suprimentos de software para projetos Node.js (NPM), Python (PyPI)
e .NET (NuGet), consultando a base de vulnerabilidades [OSV](https://api.osv.dev) e
classificando o risco com um semáforo (verde / amarelo / vermelho) no terminal, em JSON
ou em um painel web local. Para cada pacote vulnerável, sugere a versão corrigida e o
comando de atualização do ecossistema, ordenando os reparos por severidade (CVSS/OSV).

## Visão

O **Vigia Supply Chain** lê o inventário de dependências de um projeto:

- **NPM**: `package-lock.json`
- **PyPI**: `requirements.txt`
- **NuGet**: `packages.lock.json` (dependências por framework, tipo `Direct`/`Transitive` e
  versão `resolved`); quando não há lock no diretório do projeto, lê os `PackageReference`
  (`Include`/`Version`) dos arquivos `.csproj`, resolvendo referências sem `Version` pelas
  versões centrais de `Directory.Packages.props` (`PackageVersion` `Include`/`Version`),
  procurando o arquivo no diretório do projeto e subindo a árvore até encontrar o mais próximo
  (Central Package Management do .NET)
- Extensões do VS Code instaladas

Depois consulta a API `api.osv.dev/v1/querybatch` (enviando nome, ecossistema e versão de
cada pacote) para verificar vulnerabilidades conhecidas, busca o detalhe de cada ID
encontrado em `GET /v1/vulns/{id}` (com cache em memória) e emite um relatório com
classificação de risco por semáforo e top 10 reparos ordenados por severidade. Os
ecossistemas enviados à OSV são `npm`, `PyPI` e `NuGet`.

Objetivo: detecção rápida de dependências vulneráveis antes de entregar código em produção,
sem segredos nem chaves de API (a OSV é pública e não requer autenticação).

## Sugestões de reparo e severidade

Para cada pacote vulnerável o relatório mostra:

- **Versão atual** (`versao` no JSON)
- **Versão segura sugerida** (`versao_segura_sugerida`), extraída de
  `affected[].ranges[].events[].fixed` quando existe correção publicada
- **Comando de atualização** (`comando_atualizacao`) conforme o ecossistema:
  - npm: `npm install pacote@versao`
  - PyPI: `pip install pacote==versao`
  - NuGet: `dotnet add package Pacote --version versao`
- **Sem correção publicada** (`sem_correcao_publicada: true`) com
  `mitigacao` genérica quando a OSV não informa uma versão corrigida

Quando um pacote tem várias vulnerabilidades, a versão segura sugerida é a maior entre as
versões corrigidas necessárias para resolver todas elas. As vulnerabilidades e os pacotes
são ordenados por severidade usando `severity`/CVSS da OSV (CVSS v2.0, v3.0, v3.1 e v4.0)
e, como fallback, `database_specific.severity`. O terminal exibe o **top 10 reparos**.

## Arquitetura

```
vigia-supply-chain/
├── cmd/vigia/
│   └── main.go          # ponto de entrada: flags -projeto, -json e -web
├── internal/analise/
│   └── analise.go       # orquestracao compartilhada (inventario + OSV + relatorio)
├── internal/web/
│   ├── web.go           # servidor HTTP em 127.0.0.1:8770, rotas e API JSON
│   ├── index.html       # pagina unica embutida com go:embed (HTML/CSS/JS)
│   └── web_test.go      # testes do handler HTTP com httptest
├── internal/inventario/
│   ├── inventario.go    # package-lock.json, requirements.txt, NuGet (packages.lock.json/.csproj + Directory.Packages.props), code --list-extensions
│   ├── inventario_test.go
│   ├── nuget_test.go     # testes dos parsers .NET com fixtures (lock e CPM)
│   └── testdata/
│       ├── nuget/        # fixtures packages.lock.json e Sample.csproj
│       └── cpm/          # fixture Central Package Management (Directory.Packages.props + csproj)
├── internal/osv/
│   ├── osv.go           # cliente da API api.osv.dev/v1/querybatch e /v1/vulns/{id}
│   ├── reparo.go        # extração de affected.ranges.events.fixed
│   ├── severidade.go    # severidade/CVSS (v2, v3 e v4) e fallback database_specific
│   └── osv_test.go
├── internal/relatorio/
│   ├── relatorio.go     # semaforo, reparos, ordenacao, impressao terminal e JSON
│   └── relatorio_test.go
├── internal/versao/
│   ├── versao.go        # comparacao de versoes npm/NuGet (semver) e PyPI (PEP 440)
│   └── versao_test.go
├── go.mod
└── README.md
```

Camadas:

- `cmd/vigia`: orquestração da linha de comando (flags, chamada do núcleo e saída).
- `internal/analise`: orquestração reutilizada pelo CLI e pelo painel web; lê o inventário,
  consulta a OSV (com cache em memória) e gera o relatório.
- `internal/web`: painel local com página única embutida e API `POST /api/analise`.
- `internal/inventario`: parsers de lockfiles NPM/PyPI/NuGet, `.csproj` e lista de extensões do VS Code.
- `internal/osv`: cliente HTTP para `POST /v1/querybatch` e `GET /v1/vulns/{id}` da OSV,
  com cache em memória dos detalhes, extração de versões corrigidas e classificação de severidade.
- `internal/relatorio`: classificação do semáforo com base no total de vulnerabilidades,
  consolidação de reparos/comandos, ordenação por severidade e impressão colorida no terminal
  ou JSON no stdout.
- `internal/versao`: comparação de versões para escolher a correção correta em cada ramo.

### Classificação do semáforo

| Semaforo     | Critério |
|--------------|----------|
| Verde        | 0 vulnerabilidades com pelo menos 1 pacote analisado |
| Amarelo      | 1 a 10 vulnerabilidades |
| Vermelho     | mais de 10 vulnerabilidades |
| Inconclusivo | 0 pacotes analisados (nunca gera verde sem inventário) |

## Painel web local

O flag `-web` sobe um servidor HTTP **somente em `127.0.0.1:8770`** (loopback, sem
exposição na rede) com uma página única embutida no binário via `go:embed`. Usa apenas
a biblioteca padrão do Go, sem CDN, sem dependências de front-end e sem segredos.

```bash
# compilar e abrir o painel
go build -o vigia.exe ./cmd/vigia
./vigia.exe -web

# abra no navegador:
# http://127.0.0.1:8770
```

No painel você informa o caminho do projeto e clica em **Escanear** (ou pressiona Enter):

- **Semáforo grande** de risco (verde, amarelo, vermelho ou inconclusivo);
- **Cards de resumo** com pacotes analisados, pacotes vulneráveis, total de
  vulnerabilidades e reparos com versão segura;
- **Tabela de reparos** ordenada por severidade (CVSS/OSV) com versão atual, versão segura
  sugerida, comando de atualização copiável e mitigação quando não há correção publicada;
- **Estado de carregamento** (botão, barra e pulso no semáforo) e **erro claro** em caso de
  caminho inválido, JSON malformado, falha de inventário ou indisponibilidade da OSV.

A API usada pela página também pode ser testada localmente:

```bash
curl -s -X POST http://127.0.0.1:8770/api/analise \
  -H "Content-Type: application/json" \
  -d '{"caminho":"/caminho/do/projeto"}'
```

O handler HTTP é coberto por testes com `httptest` (página embutida, sucesso com OSV
simulada, cache de detalhes, relatório inconclusivo, validações de entrada, erro da OSV e
restrição de endereço).

## Roadmap

- [x] Esqueleto do projeto (go.mod, cmd, internal, testes, README)
- [x] Suporte a .NET/NuGet: `packages.lock.json` e fallback para `.csproj` (`PackageReference`)
- [x] Central Package Management: `Directory.Packages.props` subindo a árvore e resolução de `PackageReference` sem `Version`
- [x] Semáforo `inconclusivo` quando 0 pacotes são analisados
- [x] Sugestões de reparo: versão corrigida (OSV `fixed`), comando por ecossistema,
  mitigação genérica e ordenação por severidade/CVSS
- [x] Painel web local (`-web` em `127.0.0.1:8770`) com página única embutida via `go:embed`, API JSON e testes com `httptest`
- [ ] CLI robusta: flag -saida para escrever arquivo de relatório
- [ ] Suporte a `package.json` (dependências diretas + devDependencies)
- [ ] Suporte a `Pipfile.lock` e `poetry.lock`
- [ ] Cache local de consultas OSV (evitar requisições repetidas)
- [ ] CI/CD: varredura automática em pull requests com falha no semáforo vermelho
- [ ] Integração com SBOM (CycloneDX / SPDX) como entrada e saída

## Como executar

```bash
# Build
go build ./cmd/vigia

# Execução com relatório no terminal
vigia -projeto ./caminho/do/projeto

# Execução com relatório em JSON
vigia -projeto ./caminho/do/projeto -json

# Painel web local em http://127.0.0.1:8770
vigia -web

# Testes
go test ./...

# Vet
go vet ./...
```

Não há segredos nem chaves de API necessários. A API OSV é pública e gratuita.
