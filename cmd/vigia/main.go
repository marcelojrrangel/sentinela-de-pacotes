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
	pacotesOSV := osv.MapearInventario(npmOSV, pythonOSV)
	vulns, err := client.ConsultarBatch(pacotesOSV)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao consultar OSV: %v\n", err)
		os.Exit(1)
	}

	pacotesResumo := make([]relatorio.PacoteResumo, 0, len(pacotesOSV))
	for i, p := range pacotesOSV {
		vulnsResumo := make([]relatorio.VulnerabilidadeResumo, 0, len(vulns[i]))
		for _, v := range vulns[i] {
			vulnsResumo = append(vulnsResumo, relatorio.VulnerabilidadeResumo{
				ID:      v.ID,
				Sumario: v.Sumario,
			})
		}
		pacotesResumo = append(pacotesResumo, relatorio.PacoteResumo{
			Nome:           p.Nome,
			Versao:         p.Versao,
			Ecossistema:    p.Ecossistema,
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
