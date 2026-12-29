// Package exportacao gera os formatos de saida do relatorio de varredura:
// HTML standalone (imprimivel para PDF pelo navegador) e JSON.
package exportacao

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

type dadosHTML struct {
	*analise.Varredura
	GeradoEm string
}

// JSON serializa a varredura como JSON indentado, sem escapar HTML.
func JSON(v *analise.Varredura) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("varredura vazia")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// HTML gera um relatorio HTML standalone, com CSS embutido e botao de
// impressao, pronto para ser salvo como PDF pelo navegador.
func HTML(v *analise.Varredura) (string, error) {
	if v == nil {
		return "", fmt.Errorf("varredura vazia")
	}

	funcs := template.FuncMap{
		"classeSemaforo":   classeSemaforo,
		"rotuloSemaforo":   rotuloSemaforo,
		"classeSeveridade": classeSeveridade,
		"rotuloSeveridade": rotuloSeveridade,
		"formatarCVSS":     func(v float64) string { return fmt.Sprintf("%.1f", v) },
		"temVulneraveis":   func(p relatorio.PacoteResumo) bool { return len(p.Vulnerabilidades) > 0 },
	}

	tpl, err := template.New("relatorio").Funcs(funcs).Parse(modeloHTML)
	if err != nil {
		return "", fmt.Errorf("montar template: %w", err)
	}

	var buf bytes.Buffer
	dados := dadosHTML{
		Varredura: v,
		GeradoEm:  time.Now().Format("02/01/2006 15:04:05"),
	}
	if err := tpl.Execute(&buf, dados); err != nil {
		return "", fmt.Errorf("gerar HTML: %w", err)
	}
	return buf.String(), nil
}

func classeSemaforo(s relatorio.Semaforo) string {
	switch s {
	case relatorio.Verde:
		return "verde"
	case relatorio.Amarelo:
		return "amarelo"
	case relatorio.Vermelho:
		return "vermelho"
	case relatorio.Inconclusivo:
		return "inconclusivo"
	default:
		return "erro"
	}
}

func rotuloSemaforo(s relatorio.Semaforo) string {
	switch s {
	case relatorio.Verde:
		return "Verde"
	case relatorio.Amarelo:
		return "Amarelo"
	case relatorio.Vermelho:
		return "Vermelho"
	case relatorio.Inconclusivo:
		return "Inconclusivo"
	default:
		return "Erro"
	}
}

func classeSeveridade(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critica", "crítica", "critical":
		return "crit"
	case "alta", "high":
		return "alta"
	case "media", "média", "medium", "moderate":
		return "media"
	case "baixa", "low":
		return "baixa"
	default:
		return "desc"
	}
}

func rotuloSeveridade(s string) string {
	switch classeSeveridade(s) {
	case "crit":
		return "Crítica"
	case "alta":
		return "Alta"
	case "media":
		return "Média"
	case "baixa":
		return "Baixa"
	default:
		return "Desconhecida"
	}
}

const modeloHTML = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório Sentinela de Pacotes - {{.Raiz}}</title>
<style>
  :root {
    --text: #172033;
    --muted: #5b6b84;
    --line: #d9e1ec;
    --bg: #f3f6fa;
    --panel: #ffffff;
    --verde: #15803d;
    --amarelo: #a16207;
    --vermelho: #b91c1c;
    --inconclusivo: #1d4ed8;
    --erro: #c2410c;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.5;
    font-size: 14px;
  }
  .pagina { max-width: 1040px; margin: 0 auto; padding: 28px 24px 40px; }
  header.topo {
    display: flex; justify-content: space-between; align-items: flex-start;
    gap: 16px; flex-wrap: wrap; margin-bottom: 20px;
  }
  .marca { font-size: 20px; font-weight: 800; letter-spacing: .08em; }
  .marca span { color: #0369a1; font-weight: 500; }
  .subtitulo { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
  .acoes { display: flex; gap: 10px; align-items: center; }
  .btn-imprimir {
    border: 0; border-radius: 8px; padding: 10px 16px; cursor: pointer;
    background: #0369a1; color: #fff; font-weight: 700; font-size: 13px;
  }
  .btn-imprimir:hover { background: #075985; }
  .cartao {
    background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
    padding: 18px 20px; margin-bottom: 16px;
  }
  .resumo { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }
  .semaforo-badge {
    display: inline-flex; align-items: center; gap: 8px;
    border-radius: 999px; padding: 7px 14px; font-weight: 800;
    font-size: 12.5px; letter-spacing: .06em; text-transform: uppercase;
    border: 1px solid transparent; white-space: nowrap;
  }
  .semaforo-badge::before {
    content: ""; width: 10px; height: 10px; border-radius: 50%;
    background: currentColor; display: inline-block;
  }
  .sem-verde { color: var(--verde); background: #dcfce7; border-color: #86efac; }
  .sem-amarelo { color: var(--amarelo); background: #fef3c7; border-color: #fcd34d; }
  .sem-vermelho { color: var(--vermelho); background: #fee2e2; border-color: #fca5a5; }
  .sem-inconclusivo { color: var(--inconclusivo); background: #dbeafe; border-color: #93c5fd; }
  .sem-erro { color: var(--erro); background: #ffedd5; border-color: #fdba74; }
  .totais {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 10px; margin-top: 16px;
  }
  .total { border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; background: #fafcff; }
  .total .rotulo { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
  .total .valor { font-size: 24px; font-weight: 800; margin-top: 2px; }
  .total .valor.alerta { color: var(--vermelho); }
  h2.secao { font-size: 16px; margin: 26px 0 10px; }
  .raiz { color: var(--muted); font-size: 12.5px; word-break: break-all; }
  .meta { color: var(--muted); font-size: 12.5px; }
  .projeto { break-inside: avoid-page; page-break-inside: avoid; }
  .projeto-cabecalho {
    display: flex; justify-content: space-between; align-items: flex-start;
    gap: 12px; flex-wrap: wrap; margin-bottom: 8px;
  }
  .projeto-nome { font-size: 16px; font-weight: 800; word-break: break-word; }
  .projeto-caminho { color: var(--muted); font-size: 12px; word-break: break-all; margin-top: 2px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0 10px; }
  .chip {
    display: inline-block; border-radius: 999px; padding: 2px 9px;
    background: #eef3f9; border: 1px solid var(--line); color: #334155; font-size: 11.5px;
  }
  .contagens { color: var(--muted); font-size: 12.5px; margin-bottom: 8px; }
  .aviso {
    border: 1px solid #fcd34d; background: #fffbeb; color: #92400e;
    border-radius: 8px; padding: 8px 10px; margin: 8px 0; font-size: 12.5px;
  }
  .erro {
    border: 1px solid #fdba74; background: #fff7ed; color: #9a3412;
    border-radius: 8px; padding: 8px 10px; margin: 8px 0; font-size: 12.5px;
  }
  .ok { color: var(--verde); font-size: 13px; font-weight: 600; margin: 6px 0 0; }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 12.5px; }
  th {
    text-align: left; text-transform: uppercase; letter-spacing: .05em; font-size: 10.5px;
    color: var(--muted); border-bottom: 2px solid var(--line); padding: 7px 8px;
  }
  td { border-bottom: 1px solid var(--line); padding: 8px 8px; vertical-align: top; }
  tr.vulns td { border-bottom: 1px solid var(--line); background: #fafcff; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 10.5px; font-weight: 800; text-transform: uppercase; letter-spacing: .04em;
    border: 1px solid transparent; white-space: nowrap;
  }
  .badge.crit { color: #991b1b; background: #fee2e2; border-color: #fca5a5; }
  .badge.alta { color: #9a3412; background: #ffedd5; border-color: #fdba74; }
  .badge.media { color: #854d0e; background: #fef9c3; border-color: #fde047; }
  .badge.baixa { color: #166534; background: #dcfce7; border-color: #86efac; }
  .badge.desc { color: #334155; background: #e2e8f0; border-color: #cbd5e1; }
  .pkg { font-weight: 700; word-break: break-word; }
  .versao { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .versao.segura { color: var(--verde); font-weight: 700; }
  .sem-fix { color: var(--vermelho); font-weight: 600; }
  code.cmd {
    display: inline-block; font-family: ui-monospace, Consolas, monospace;
    font-size: 11.5px; background: #0f172a; color: #e0f2fe; border-radius: 5px;
    padding: 3px 7px; word-break: break-all;
  }
  ul.lista-vulns { margin: 0; padding-left: 16px; }
  ul.lista-vulns li { margin: 2px 0; }
  .mitigacao { color: var(--muted); font-size: 11.5px; margin-top: 3px; }
  footer.rodape {
    margin-top: 26px; padding-top: 12px; border-top: 1px solid var(--line);
    color: var(--muted); font-size: 11.5px; text-align: center;
  }
  @media print {
    body { background: #fff; font-size: 11.5px; }
    .pagina { max-width: none; padding: 0; }
    .no-print { display: none !important; }
    .cartao { border-color: #bbb; break-inside: avoid; }
    .projeto { break-inside: avoid-page; page-break-inside: avoid; }
    h2.secao { break-after: avoid; }
    table { font-size: 10.5px; }
    a { color: inherit; text-decoration: none; }
  }
  @page { margin: 12mm; }
</style>
</head>
<body>
<div class="pagina">
  <header class="topo">
    <div>
      <div class="marca">VIGIA <span>SUPPLY CHAIN</span></div>
      <div class="subtitulo">Relatório de varredura recursiva de dependências &middot; gerado em {{.GeradoEm}}</div>
      <div class="raiz">Raiz: {{.Raiz}}</div>
    </div>
    <div class="acoes no-print">
      <button type="button" class="btn-imprimir" onclick="window.print()">Imprimir / Salvar PDF</button>
    </div>
  </header>

  <section class="cartao">
    <div class="resumo">
      <span class="semaforo-badge sem-{{classeSemaforo .Semaforo}}">{{rotuloSemaforo .Semaforo}}</span>
      <span class="meta">Semáforo geral da varredura</span>
    </div>
    <div class="totais">
      <div class="total"><div class="rotulo">Projetos</div><div class="valor">{{.Totais.Projetos}}</div></div>
      <div class="total"><div class="rotulo">Pacotes analisados</div><div class="valor">{{.Totais.Pacotes}}</div></div>
      <div class="total"><div class="rotulo">Pacotes vulneráveis</div><div class="valor">{{.Totais.PacotesVulneraveis}}</div></div>
      <div class="total"><div class="rotulo">Vulnerabilidades</div><div class="valor{{if gt .Totais.Vulnerabilidades 0}} alerta{{end}}">{{.Totais.Vulnerabilidades}}</div></div>
      <div class="total"><div class="rotulo">Reparos com versão segura</div><div class="valor">{{.Totais.Reparos}}</div></div>
    </div>
    <div class="meta" style="margin-top:12px">
      Verde: {{.Totais.ProjetosVerde}} &middot; Amarelo: {{.Totais.ProjetosAmarelo}} &middot; Vermelho: {{.Totais.ProjetosVermelho}} &middot; Inconclusivo: {{.Totais.ProjetosInconclusivo}} &middot; Erro: {{.Totais.ProjetosErro}}
    </div>
  </section>

  {{if .Avisos}}
  <section class="cartao">
    <strong>Avisos da descoberta</strong>
    <ul>{{range .Avisos}}<li>{{.}}</li>{{end}}</ul>
  </section>
  {{end}}

  <h2 class="secao">Projetos ({{len .Projetos}})</h2>

  {{if not .Projetos}}
  <section class="cartao"><p class="meta">Nenhum projeto com manifesto suportado foi encontrado nesta pasta.</p></section>
  {{end}}

  {{range .Projetos}}
  <section class="cartao projeto">
    <div class="projeto-cabecalho">
      <div>
        <div class="projeto-nome">{{.Nome}}</div>
        <div class="projeto-caminho">{{.Relativo}} &middot; {{.Caminho}}</div>
      </div>
      <span class="semaforo-badge sem-{{classeSemaforo .Semaforo}}">{{rotuloSemaforo .Semaforo}}</span>
    </div>

    <div class="chips">
      {{range .Ecossistemas}}<span class="chip">{{.}}</span>{{end}}
      {{range .Manifestos}}<span class="chip">{{.Tipo}}: {{.Caminho}}</span>{{end}}
    </div>

    <div class="contagens">
      {{.TotalPacotes}} pacote(s) analisado(s) &middot; {{.TotalPacotesVulneraveis}} vulnerável(is) &middot; {{.TotalVulnerabilidades}} vulnerabilidade(s) &middot; {{.TotalReparos}} reparo(s) com versão segura
    </div>

    {{if .Erro}}
    <div class="erro"><strong>Falha ao analisar este projeto:</strong> {{.Erro}}</div>
    {{end}}

    {{range .Avisos}}
    <div class="aviso">Aviso: {{.}}</div>
    {{end}}

    {{if not .Erro}}
      {{if .TotalPacotes}}
        {{if not .TotalVulnerabilidades}}
        <p class="ok">Nenhum reparo necessário: nenhuma vulnerabilidade conhecida encontrada.</p>
        {{else}}
        <table>
          <thead>
            <tr>
              <th>Severidade</th>
              <th>Pacote</th>
              <th>Versão atual</th>
              <th>Versão segura</th>
              <th>Comando de atualização</th>
            </tr>
          </thead>
          <tbody>
            {{range .Pacotes}}{{if temVulneraveis .}}
            <tr>
              <td>
                <span class="badge {{classeSeveridade .SeveridadeMaxima}}">{{rotuloSeveridade .SeveridadeMaxima}}</span>
                {{if gt .PontuacaoMaximaCVSS 0.0}}<div class="meta">CVSS {{formatarCVSS .PontuacaoMaximaCVSS}}</div>{{end}}
              </td>
              <td>
                <div class="pkg">{{.Nome}}</div>
                <div class="meta">{{.Ecossistema}} &middot; {{len .Vulnerabilidades}} vulnerabilidade(s)</div>
              </td>
              <td><span class="versao">{{.Versao}}</span></td>
              <td>
                {{if .VersaoSeguraSugerida}}
                <span class="versao segura">{{.VersaoSeguraSugerida}}</span>
                {{else}}
                <span class="sem-fix">Sem correção publicada</span>
                {{if .Mitigacao}}<div class="mitigacao">{{.Mitigacao}}</div>{{end}}
                {{end}}
              </td>
              <td>
                {{if .ComandoAtualizacao}}<code class="cmd">{{.ComandoAtualizacao}}</code>{{else}}<span class="meta">&mdash;</span>{{end}}
              </td>
            </tr>
            <tr class="vulns">
              <td colspan="5">
                <ul class="lista-vulns">
                  {{range .Vulnerabilidades}}
                  <li>
                    <strong>{{.ID}}</strong>
                    <span class="badge {{classeSeveridade .Severidade}}">{{rotuloSeveridade .Severidade}}</span>
                    {{if gt .PontuacaoCVSS 0.0}}<span class="meta">CVSS {{formatarCVSS .PontuacaoCVSS}}</span>{{end}}
                    &mdash; {{.Sumario}}
                    {{if .VersaoCorrigida}}<span class="meta">(corrigida em {{.VersaoCorrigida}})</span>{{end}}
                  </li>
                  {{end}}
                </ul>
              </td>
            </tr>
            {{end}}{{end}}
          </tbody>
        </table>
        {{end}}
      {{else}}
      <p class="meta">Relatório inconclusivo: nenhum pacote de dependência foi encontrado neste projeto.</p>
      {{end}}
    {{end}}
  </section>
  {{end}}

  <footer class="rodape">Sentinela de Pacotes &middot; relatório local &middot; sem segredos</footer>
</div>
</body>
</html>
`
