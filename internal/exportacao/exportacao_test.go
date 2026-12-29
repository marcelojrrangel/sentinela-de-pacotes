package exportacao

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/descoberta"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func varreduraExemplo() *analise.Varredura {
	return &analise.Varredura{
		Raiz:     `C:\projetos`,
		Semaforo: relatorio.Amarelo,
		Totais: analise.Totais{
			Projetos:           2,
			ProjetosVerde:      1,
			ProjetosAmarelo:    1,
			Pacotes:            3,
			PacotesVulneraveis: 1,
			Vulnerabilidades:   1,
			Reparos:            1,
		},
		Avisos: []string{"aviso de teste"},
		Projetos: []analise.ProjetoVarredura{
			{
				Nome:     `app<t>`,
				Caminho:  `C:\projetos\app<t>`,
				Relativo: "app<t>",
				Manifestos: []descoberta.Manifesto{
					{Tipo: descoberta.TipoNPM, Caminho: "app<t>/package-lock.json"},
				},
				Ecossistemas:            []string{"npm"},
				Semaforo:                relatorio.Amarelo,
				TotalPacotes:            2,
				TotalPacotesVulneraveis: 1,
				TotalVulnerabilidades:   1,
				TotalReparos:            1,
				Pacotes: []relatorio.PacoteResumo{
					{
						Nome:                 "lodash",
						Versao:               "4.17.20",
						Ecossistema:          "npm",
						SeveridadeMaxima:     "critica",
						PontuacaoMaximaCVSS:  9.8,
						VersaoSeguraSugerida: "4.17.21",
						ComandoAtualizacao:   "npm install lodash@4.17.21",
						Vulnerabilidades: []relatorio.VulnerabilidadeResumo{
							{
								ID:              "GHSA-test-0001",
								Sumario:         "Prototype <b>pollution</b>",
								Severidade:      "critica",
								PontuacaoCVSS:   9.8,
								VersaoCorrigida: "4.17.21",
							},
						},
					},
				},
			},
			{
				Nome:         "py-limpo",
				Caminho:      `C:\projetos\py-limpo`,
				Relativo:     "py-limpo",
				Ecossistemas: []string{"pypi"},
				Semaforo:     relatorio.Verde,
				TotalPacotes: 1,
				Pacotes:      []relatorio.PacoteResumo{},
			},
		},
	}
}

func TestHTMLStandaloneImprimivelEEscapado(t *testing.T) {
	v := varreduraExemplo()
	html, err := HTML(v)
	if err != nil {
		t.Fatal(err)
	}

	for _, trecho := range []string{
		"<!DOCTYPE html>",
		`<html lang="pt-BR">`,
		"Sentinela de Pacotes",
		"@media print",
		"window.print()",
		"Imprimir / Salvar PDF",
		"app&lt;t&gt;",
		"py-limpo",
		"Amarelo",
		"Verde",
		"GHSA-test-0001",
		"4.17.21",
		"npm install lodash@4.17.21",
		"aviso de teste",
	} {
		if !strings.Contains(html, trecho) {
			t.Errorf("HTML nao contem %q", trecho)
		}
	}

	if strings.Contains(html, "<script>alert") || strings.Contains(html, "app<t>") {
		t.Error("HTML nao escapou o nome do projeto")
	}
	for _, externo := range []string{"<link", "src=\"http", "href=\"http", "https://", "http://"} {
		if strings.Contains(html, externo) {
			t.Errorf("HTML standalone nao deveria conter recurso externo %q", externo)
		}
	}
}

func TestJSONExportacao(t *testing.T) {
	v := varreduraExemplo()
	dados, err := JSON(v)
	if err != nil {
		t.Fatal(err)
	}
	var decodificado analise.Varredura
	if err := json.Unmarshal(dados, &decodificado); err != nil {
		t.Fatalf("JSON invalido: %v", err)
	}
	if decodificado.Raiz != v.Raiz || len(decodificado.Projetos) != 2 {
		t.Errorf("JSON decodificado inesperado: %+v", decodificado)
	}
	if decodificado.Semaforo != relatorio.Amarelo || decodificado.Totais.Vulnerabilidades != 1 {
		t.Errorf("totais inesperados no JSON: %+v", decodificado)
	}
	if strings.Contains(string(dados), `\u003c`) {
		t.Error("JSON nao deveria escapar HTML desnecessariamente")
	}
}

func TestExportacaoRejeitaNil(t *testing.T) {
	if _, err := HTML(nil); err == nil {
		t.Error("esperado erro para HTML(nil)")
	}
	if _, err := JSON(nil); err == nil {
		t.Error("esperado erro para JSON(nil)")
	}
}
