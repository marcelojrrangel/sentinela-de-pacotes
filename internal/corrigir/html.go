package corrigir

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

// RelatorioCorrecao e a entrada para geracao do HTML de correcao.
type RelatorioCorrecao struct {
	Titulo   string
	GeradoEm string
	Projetos []ProjetoCorrecao
}

// ProjetoCorrecao resume o antes/depois e as acoes de um projeto.
type ProjetoCorrecao struct {
	Nome                     string
	Caminho                  string
	SemaforoAntes            relatorio.Semaforo
	SemaforoDepois           relatorio.Semaforo
	VulnsAntes               int
	VulnsDepois              int
	DeltaVulns               int
	PacotesVulneraveisAntes  int
	PacotesVulneraveisDepois int
	DeltaPacotesVulneraveis  int
	Resultados               []ResultadoAcao
	Erro                     string
}

// ProjetoCorrecaoDeComparativo converte um Comparativo em ProjetoCorrecao.
func ProjetoCorrecaoDeComparativo(nome, caminho string, c Comparativo) ProjetoCorrecao {
	p := ProjetoCorrecao{
		Nome:                     nome,
		Caminho:                  caminho,
		SemaforoAntes:            c.SemaforoAntes,
		SemaforoDepois:           c.SemaforoDepois,
		VulnsAntes:               totalVulns(c.Antes),
		VulnsDepois:              totalVulns(c.Depois),
		DeltaVulns:               c.DeltaVulns,
		PacotesVulneraveisAntes:  pacotesVulneraveis(c.Antes),
		PacotesVulneraveisDepois: pacotesVulneraveis(c.Depois),
		DeltaPacotesVulneraveis:  c.DeltaPacotesVulneraveis,
		Resultados:               append([]ResultadoAcao(nil), c.Resultados...),
	}
	if strings.TrimSpace(p.Nome) == "" {
		if c.Antes != nil && strings.TrimSpace(c.Antes.Projeto) != "" {
			p.Nome = c.Antes.Projeto
		} else if c.Depois != nil {
			p.Nome = c.Depois.Projeto
		}
	}
	if strings.TrimSpace(p.Caminho) == "" {
		p.Caminho = p.Nome
	}
	return p
}

// GerarHTML gera um relatorio HTML standalone (sem deps externas) para correcao.
func GerarHTML(r RelatorioCorrecao) (string, error) {
	if strings.TrimSpace(r.Titulo) == "" {
		r.Titulo = "Sentinela de Pacotes - Relatorio de Correcao"
	}
	if strings.TrimSpace(r.GeradoEm) == "" {
		r.GeradoEm = time.Now().Format("2006-01-02 15:04:05")
	}

	funcs := template.FuncMap{
		"joinArgs": func(args []string) string { return strings.Join(args, " ") },
		"comando": func(a Acao) string {
			if strings.TrimSpace(a.Bin) == "" {
				return ""
			}
			return strings.TrimSpace(a.Bin + " " + strings.Join(a.Args, " "))
		},
		"delta": func(n int) string {
			if n > 0 {
				return fmt.Sprintf("+%d", n)
			}
			return fmt.Sprintf("%d", n)
		},
		"classeDelta": func(n int) string {
			switch {
			case n < 0:
				return "delta-bom"
			case n > 0:
				return "delta-ruim"
			default:
				return "delta-neutro"
			}
		},
		"classeSemaforo": func(s relatorio.Semaforo) string {
			switch s {
			case relatorio.Verde:
				return "sem-verde"
			case relatorio.Amarelo:
				return "sem-amarelo"
			case relatorio.Vermelho:
				return "sem-vermelho"
			default:
				return "sem-inconclusivo"
			}
		},
		"classeStatus": func(s string) string {
			switch s {
			case StatusAplicado:
				return "st-aplicado"
			case StatusErro:
				return "st-erro"
			case StatusBloqueado:
				return "st-bloqueado"
			case StatusNaoSuportado:
				return "st-nao-suportado"
			default:
				return "st-pulado"
			}
		},
		"rotuloStatus": func(s string) string {
			switch s {
			case StatusAplicado:
				return "aplicado"
			case StatusErro:
				return "erro"
			case StatusBloqueado:
				return "bloqueado"
			case StatusNaoSuportado:
				return "nao-suportado"
			case StatusPulado:
				return "pulado"
			default:
				if strings.TrimSpace(s) == "" {
					return "desconhecido"
				}
				return s
			}
		},
		"temResultados": func(rs []ResultadoAcao) bool { return len(rs) > 0 },
		"inc":           func(i int) int { return i + 1 },
	}

	tmpl, err := template.New("correcao").Funcs(funcs).Parse(htmlTemplate)
	if err != nil {
		return "", fmt.Errorf("parse template html: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, r); err != nil {
		return "", fmt.Errorf("executar template html: %w", err)
	}
	return buf.String(), nil
}

const htmlTemplate = `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Titulo}}</title>
  <style>
    :root {
      --bg: #f6f8fa; --card: #ffffff; --text: #1f2328; --muted: #656d76;
      --border: #d0d7de; --verde: #1a7f37; --amarelo: #9a6700; --vermelho: #cf222e;
      --azul: #0969da; --cinza: #6e7781;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.4; }
    .container { max-width: 1200px; margin: 24px auto; padding: 0 16px; }
    h1 { margin: 0 0 4px 0; font-size: 24px; }
    h2 { margin: 0 0 12px 0; font-size: 18px; }
    h3 { margin: 16px 0 8px 0; font-size: 15px; }
    .meta { color: var(--muted); margin-bottom: 20px; font-size: 13px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .stat { border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; background: #fff; }
    .stat .label { font-size: 12px; color: var(--muted); display: block; margin-bottom: 4px; }
    .stat .value { font-size: 18px; font-weight: 700; }
    .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; color: #fff; text-transform: uppercase; }
    .sem-verde { background: var(--verde); }
    .sem-amarelo { background: var(--amarelo); }
    .sem-vermelho { background: var(--vermelho); }
    .sem-inconclusivo { background: var(--cinza); }
    .delta-bom { color: var(--verde); font-weight: 700; }
    .delta-ruim { color: var(--vermelho); font-weight: 700; }
    .delta-neutro { color: var(--muted); font-weight: 700; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border-bottom: 1px solid var(--border); padding: 8px 6px; text-align: left; vertical-align: top; }
    th { background: #f6f8fa; font-size: 12px; color: var(--muted); }
    .status { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .st-aplicado { background: #dafbe1; color: #116329; }
    .st-erro { background: #ffebe9; color: #cf222e; }
    .st-bloqueado { background: #fff8c5; color: #9a6700; }
    .st-pulado { background: #eaeef2; color: #57606a; }
    .st-nao-suportado { background: #ddf4ff; color: #0969da; }
    .muted { color: var(--muted); }
    .erro-projeto { color: var(--vermelho); font-weight: 600; margin-top: 8px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #f6f8fa; padding: 1px 4px; border-radius: 4px; word-break: break-word; }
    .nowrap { white-space: nowrap; }
    @media print {
      body { background: #fff; }
      .container { max-width: none; margin: 0; padding: 0; }
      .card { break-inside: avoid; box-shadow: none; }
      a { color: inherit; text-decoration: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>{{.Titulo}}</h1>
    <div class="meta">Gerado em {{.GeradoEm}}</div>

    {{range .Projetos}}
    <div class="card">
      <h2>{{.Nome}}</h2>
      <div class="meta">{{.Caminho}}</div>

      <div class="grid">
        <div class="stat">
          <span class="label">Semaforo (antes -&gt; depois)</span>
          <span class="value">
            <span class="badge {{classeSemaforo .SemaforoAntes}}">{{if .SemaforoAntes}}{{.SemaforoAntes}}{{else}}-{{end}}</span>
            &rarr;
            <span class="badge {{classeSemaforo .SemaforoDepois}}">{{if .SemaforoDepois}}{{.SemaforoDepois}}{{else}}-{{end}}</span>
          </span>
        </div>
        <div class="stat">
          <span class="label">Vulnerabilidades (antes -&gt; depois)</span>
          <span class="value">{{.VulnsAntes}} &rarr; {{.VulnsDepois}} <span class="{{classeDelta .DeltaVulns}}">({{delta .DeltaVulns}})</span></span>
        </div>
        <div class="stat">
          <span class="label">Pacotes vulneraveis (antes -&gt; depois)</span>
          <span class="value">{{.PacotesVulneraveisAntes}} &rarr; {{.PacotesVulneraveisDepois}} <span class="{{classeDelta .DeltaPacotesVulneraveis}}">({{delta .DeltaPacotesVulneraveis}})</span></span>
        </div>
      </div>

      {{if .Erro}}<div class="erro-projeto">Erro: {{.Erro}}</div>{{end}}

      <h3>Acoes</h3>
      {{if temResultados .Resultados}}
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Status</th>
            <th>Pacote</th>
            <th>Versao</th>
            <th>Mudanca</th>
            <th>Comando</th>
            <th>Motivo / Mensagem</th>
          </tr>
        </thead>
        <tbody>
          {{range $i, $r := .Resultados}}
          <tr>
            <td class="nowrap">{{ inc $i }}</td>
            <td><span class="status {{classeStatus $r.Status}}">{{rotuloStatus $r.Status}}</span></td>
            <td><code>{{$r.Acao.Nome}}</code> <span class="muted">({{$r.Acao.Ecossistema}})</span></td>
            <td class="nowrap">{{$r.Acao.De}} &rarr; {{$r.Acao.Para}}</td>
            <td>{{$r.Acao.Mudanca}}</td>
            <td>{{if comando $r.Acao}}<code>{{comando $r.Acao}}</code>{{else}}<span class="muted">-</span>{{end}}</td>
            <td>{{if $r.Mensagem}}{{$r.Mensagem}}{{else if $r.Acao.Motivo}}{{$r.Acao.Motivo}}{{else}}<span class="muted">-</span>{{end}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
      {{else}}
      <p class="muted">Nenhuma acao registrada.</p>
      {{end}}
    </div>
    {{end}}
  </div>
</body>
</html>`
