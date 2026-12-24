// Package analise orquestra o inventario, a consulta OSV e a geracao do relatorio.
// O CLI e o painel web compartilham esta mesma implementacao.
package analise

import (
	"fmt"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

// Resultado reune o relatorio gerado e avisos nao fatais da analise.
type Resultado struct {
	*relatorio.Relatorio
	Avisos []string `json:"avisos,omitempty"`
}

// Analisar le o inventario do projeto, consulta a OSV e retorna o relatorio.
// Se client for nil, um novo cliente OSV padrao e criado.
func Analisar(projeto string, client *osv.Cliente) (*Resultado, error) {
	inv, err := inventario.Ler(projeto)
	if err != nil {
		return nil, fmt.Errorf("ler inventario: %w", err)
	}

	if client == nil {
		client = osv.NewClient()
	}

	npmOSV := make([]osv.PacoteInventario, 0, len(inv.NPM))
	for _, p := range inv.NPM {
		npmOSV = append(npmOSV, osv.PacoteInventario{Nome: p.Nome, Versao: p.Versao})
	}
	pythonOSV := make([]osv.PacoteInventario, 0, len(inv.Python))
	for _, p := range inv.Python {
		pythonOSV = append(pythonOSV, osv.PacoteInventario{Nome: p.Nome, Versao: p.Versao})
	}
	nugetOSV := make([]osv.PacoteInventario, 0, len(inv.NuGet))
	for _, p := range inv.NuGet {
		nugetOSV = append(nugetOSV, osv.PacoteInventario{Nome: p.Nome, Versao: p.Versao})
	}

	pacotesOSV := osv.MapearInventario(npmOSV, pythonOSV, nugetOSV)
	vulns, err := client.ConsultarBatch(pacotesOSV)
	if err != nil {
		return nil, fmt.Errorf("consultar OSV: %w", err)
	}

	idsUnicos := make([]string, 0)
	vistos := make(map[string]bool)
	for _, porPacote := range vulns {
		for _, v := range porPacote {
			if v.ID == "" || vistos[v.ID] {
				continue
			}
			vistos[v.ID] = true
			idsUnicos = append(idsUnicos, v.ID)
		}
	}

	var avisos []string
	detalhes, err := client.BuscarDetalhes(idsUnicos)
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("falha ao obter detalhes OSV: %v", err))
	}

	pacotesResumo := make([]relatorio.PacoteResumo, 0, len(pacotesOSV))
	for i, p := range pacotesOSV {
		vulnsResumo := make([]relatorio.VulnerabilidadeResumo, 0)
		if i < len(vulns) {
			for _, v := range vulns[i] {
				detalhe := detalhes[v.ID]
				sumario := detalhe.Summary
				if sumario == "" {
					sumario = v.Sumario
				}
				classificacao := osv.ClassificarSeveridade(detalhe)
				versaoCorrigida := osv.ExtrairVersaoCorrigida(detalhe, p.Ecossistema, p.Nome, p.Versao)
				vulnsResumo = append(vulnsResumo, relatorio.VulnerabilidadeResumo{
					ID:              v.ID,
					Sumario:         sumario,
					Severidade:      classificacao.Rotulo,
					PontuacaoCVSS:   classificacao.Pontuacao,
					VetorCVSS:       classificacao.Vetor,
					VersaoCorrigida: versaoCorrigida,
				})
			}
		}
		pacotesResumo = append(pacotesResumo, relatorio.PacoteResumo{
			Nome:             p.Nome,
			Versao:           p.Versao,
			Ecossistema:      p.Ecossistema,
			Vulnerabilidades: vulnsResumo,
		})
	}

	return &Resultado{
		Relatorio: relatorio.Gerar(projeto, pacotesResumo),
		Avisos:    avisos,
	}, nil
}
