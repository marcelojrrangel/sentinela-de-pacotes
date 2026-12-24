# Vigia Supply Chain

Analisador de cadeia de suprimentos de software para projetos Node.js (NPM) e Python (PyPI),
consultando a base de vulnerabilidades [OSV](https://api.osv.dev) e classificando o risco
com um semáforo (verde / amarelo / vermelho) no terminal e em JSON.

## Visão

O **Vigia Supply Chain** lê o inventário de dependências de um projeto (`package-lock.json`,
`requirements.txt` e extensões do VS Code instaladas), consulta a API `api.osv.dev/v1/querybatch`
(enviando nome, ecossistema e versão de cada pacote) para verificar vulnerabilidades conhecidas,
busca o `summary` de cada ID encontrado em `GET /v1/vulns/{id}` (com cache em memória) e emite
um relatório simples com classificação de risco por semáforo.

Objetivo: detecção rápida de dependências vulneráveis antes de entregar código em produção,
sem segredos nem chaves de API (a OSV é pública e não requer autenticação).

## Arquitetura

```
vigia-supply-chain/
├── cmd/vigia/
│   └── main.go          # ponto de entrada: flags -projeto e -json
├── internal/inventario/
│   ├── inventario.go    # leitura de package-lock.json, requirements.txt, code --list-extensions
│   └── inventario_test.go
├── internal/osv/
│   ├── osv.go           # cliente da API api.osv.dev/v1/querybatch
│   └── osv_test.go
├── internal/relatorio/
│   ├── relatorio.go     # semaforo verde/amarelo/vermelho, impressao terminal e JSON
│   └── relatorio_test.go
├── go.mod
└── README.md
```

Camadas:

- `cmd/vigia`: orquestração da linha de comando (flags, chamada sequencial das camadas).
- `internal/inventario`: parsers de lockfiles e lista de extensões do VS Code.
- `internal/osv`: cliente HTTP para `POST /v1/querybatch` e `GET /v1/vulns/{id}` da OSV,
  com cache em memória dos sumários.
- `internal/relatorio`: classificação do semáforo com base no total de vulnerabilidades e
  impressão colorida no terminal ou JSON no stdout.

### Classificação do semáforo

| Semaforo | Critério |
|----------|----------|
| Verde    | 0 vulnerabilidades |
| Amarelo  | 1 a 10 vulnerabilidades |
| Vermelho | mais de 10 vulnerabilidades |

## Roadmap

- [x] Esqueleto do projeto (go.mod, cmd, internal, testes, README)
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

# Testes
go test ./...

# Vet
go vet ./...
```

Não há segredos nem chaves de API necessários. A API OSV é pública e gratuita.
