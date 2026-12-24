package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/web"
)

func main() {
	projeto := flag.String("projeto", "", "caminho do diretorio do projeto a varrer")
	json := flag.Bool("json", false, "imprime o relatorio em JSON")
	webFlag := flag.Bool("web", false, "sobe o painel web local em http://127.0.0.1:8770")
	flag.Parse()

	if *webFlag {
		servidor := web.NovoServidor(nil)
		fmt.Printf("Vigia Supply Chain - painel web em http://%s\n", servidor.Addr)
		fmt.Println("Pressione Ctrl+C para encerrar.")
		if err := servidor.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "erro ao iniciar painel web: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *projeto == "" {
		fmt.Fprintln(os.Stderr, "erro: informe -projeto <caminho> ou use -web para abrir o painel")
		os.Exit(2)
	}

	resultado, err := analise.Analisar(*projeto, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao analisar projeto: %v\n", err)
		os.Exit(1)
	}
	for _, aviso := range resultado.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	if *json {
		if err := relatorio.ImprimirJSON(resultado.Relatorio); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}

	relatorio.ImprimirTerminal(resultado.Relatorio)
}
