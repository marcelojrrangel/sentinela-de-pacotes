package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func main() {
	projeto := flag.String("projeto", "", "caminho do diretorio do projeto a varrer")
	json := flag.Bool("json", false, "imprime o relatorio em JSON")
	flag.Parse()

	if *projeto == "" {
		fmt.Fprintln(os.Stderr, "erro: o flag -projeto e obrigatorio")
		os.Exit(2)
	}

	inv, err := inventario.Ler(*projeto)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao ler inventario: %v\n", err)
		os.Exit(1)
	}

	client := osv.NewClient()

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
		fmt.Fprintf(os.Stderr, "erro ao consultar OSV: %v\n", err)
		os.Exit(1)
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
	detalhes, err := client.BuscarDetalhes(idsUnicos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aviso: falha ao obter detalhes OSV: %v\n", err)
	}

	pacotesResumo := make([]relatorio.PacoteResumo, 0, len(pacotesOSV))
	for i, p := range pacotesOSV {
		vulnsResumo := make([]relatorio.VulnerabilidadeResumo, 0, len(vulns[i]))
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
		pacotesResumo = append(pacotesResumo, relatorio.PacoteResumo{
			Nome:             p.Nome,
			Versao:           p.Versao,
			Ecossistema:      p.Ecossistema,
			Vulnerabilidades: vulnsResumo,
		})
	}

	rel := relatorio.Gerar(*projeto, pacotesResumo)

	if *json {
		if err := relatorio.ImprimirJSON(rel); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}

	relatorio.ImprimirTerminal(rel)
}
