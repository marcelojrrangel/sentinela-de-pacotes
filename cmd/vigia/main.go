package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/corrigir"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/exportacao"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/web"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "corrigir" {
		executarCorrigir(os.Args[2:])
		return
	}

	projeto := flag.String("projeto", "", "caminho do diretorio do projeto (ou pasta raiz com -recursivo)")
	jsonFlag := flag.Bool("json", false, "imprime o relatorio em JSON")
	recursivo := flag.Bool("recursivo", false, "varredura recursiva a partir da pasta informada em -projeto")
	htmlSaida := flag.String("html", "", "grava o relatorio da varredura recursiva em HTML standalone no arquivo informado")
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

	if *recursivo {
		executarVarreduraRecursiva(*projeto, *jsonFlag, *htmlSaida)
		return
	}

	if *htmlSaida != "" {
		fmt.Fprintln(os.Stderr, "erro: -html so pode ser usado junto com -recursivo")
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

	if *jsonFlag {
		if err := relatorio.ImprimirJSON(resultado.Relatorio); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}

	relatorio.ImprimirTerminal(resultado.Relatorio)
}

func executarCorrigir(args []string) {
	fs := flag.NewFlagSet("corrigir", flag.ExitOnError)
	projeto := fs.String("projeto", "", "caminho do diretorio do projeto")
	incluirMajor := fs.Bool("incluir-major", false, "inclui correcoes major/desconhecida no plano")
	jsonSaida := fs.Bool("json", false, "imprime o plano em JSON")
	fs.Parse(args)

	if *projeto == "" {
		fmt.Fprintln(os.Stderr, "erro: informe -projeto <caminho>")
		os.Exit(2)
	}

	inv, err := inventario.Ler(*projeto)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao ler inventario: %v\n", err)
		os.Exit(1)
	}

	resultado, err := analise.Analisar(*projeto, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao analisar projeto: %v\n", err)
		os.Exit(1)
	}
	for _, aviso := range resultado.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	plano := corrigir.Plano(resultado.Relatorio, inv, corrigir.Opcoes{IncluirMajor: *incluirMajor})

	if *jsonSaida {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(plano); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}

	imprimirPlanoCorrigir(plano)
}

func imprimirPlanoCorrigir(plano []corrigir.Acao) {
	fmt.Println("VIGIA Supply Chain - Plano de correcao (dry-run)")
	fmt.Printf("Acoes: %d\n\n", len(plano))
	if len(plano) == 0 {
		fmt.Println("Nenhuma correcao sugerida.")
		return
	}
	for i, a := range plano {
		fmt.Printf("%d. [%s] %s@%s -> %s (%s) [%s]\n", i+1, a.Decisao, a.Nome, a.De, a.Para, a.Ecossistema, a.Mudanca)
		if a.Bin != "" {
			fmt.Printf("   Comando: %s %s\n", a.Bin, strings.Join(a.Args, " "))
		}
		if a.Motivo != "" {
			fmt.Printf("   Motivo: %s\n", a.Motivo)
		}
	}
}

func executarVarreduraRecursiva(raiz string, imprimirJSON bool, htmlSaida string) {
	var ultimoAtual string
	var totalProjetos int
	var mostrouProgresso bool
	resultado, err := analise.AnalisarRaiz(raiz, nil, func(p analise.Progresso) {
		if p.Fase == analise.FaseAnalise && p.Atual != "" && p.Atual != ultimoAtual {
			ultimoAtual = p.Atual
			totalProjetos = p.Total
			mostrouProgresso = true
			fmt.Fprintf(os.Stderr, "\rAnalisando %d/%d: %s", p.Analisados+1, p.Total, p.Atual)
		}
	})
	if mostrouProgresso {
		if err != nil {
			fmt.Fprintln(os.Stderr)
		} else {
			fmt.Fprintf(os.Stderr, "\rAnalisados %d/%d projetos%s\n", totalProjetos, totalProjetos, strings.Repeat(" ", 20))
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao varrer recursivamente: %v\n", err)
		os.Exit(1)
	}
	for _, aviso := range resultado.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	if htmlSaida != "" {
		pagina, err := exportacao.HTML(resultado)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar HTML: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(htmlSaida, []byte(pagina), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gravar HTML em %s: %v\n", htmlSaida, err)
			os.Exit(1)
		}
	}

	if imprimirJSON {
		dados, err := exportacao.JSON(resultado)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(dados))
	} else {
		imprimirVarredura(resultado)
		if htmlSaida != "" {
			fmt.Printf("Relatorio HTML gravado em %s\n", htmlSaida)
		}
	}
}

func imprimirVarredura(v *analise.Varredura) {
	corGeral := corSemaforo(v.Semaforo)
	reset := "\033[0m"
	fmt.Printf("%sVIGIA Supply Chain - Varredura recursiva: %s%s\n", corGeral, v.Raiz, reset)
	fmt.Printf("%sSemaforo geral: %s%s | Projetos: %d | Pacotes: %d | Vulnerabilidades: %d\n",
		corGeral, v.Semaforo, reset, v.Totais.Projetos, v.Totais.Pacotes, v.Totais.Vulnerabilidades)
	fmt.Printf("Projetos: verde %d | amarelo %d | vermelho %d | inconclusivo %d | erro %d\n\n",
		v.Totais.ProjetosVerde, v.Totais.ProjetosAmarelo, v.Totais.ProjetosVermelho,
		v.Totais.ProjetosInconclusivo, v.Totais.ProjetosErro)

	if len(v.Projetos) == 0 {
		fmt.Println("Nenhum projeto com manifesto suportado foi encontrado nesta pasta.")
		return
	}

	for _, p := range v.Projetos {
		cor := corSemaforo(p.Semaforo)
		fmt.Printf("%s[%s]%s %s (%s)\n", cor, strings.ToUpper(string(p.Semaforo)), reset, p.Nome, p.Relativo)
		fmt.Printf("   Caminho: %s\n", p.Caminho)
		if len(p.Ecossistemas) > 0 || len(p.Manifestos) > 0 {
			fmt.Printf("   Ecossistemas: %s | Manifestos: %d\n", strings.Join(p.Ecossistemas, ", "), len(p.Manifestos))
		}
		if p.Erro != "" {
			fmt.Printf("   Erro: %s\n", p.Erro)
			fmt.Println()
			continue
		}
		fmt.Printf("   Pacotes: %d | Pacotes vulneraveis: %d | Vulnerabilidades: %d | Reparos com versao segura: %d\n",
			p.TotalPacotes, p.TotalPacotesVulneraveis, p.TotalVulnerabilidades, p.TotalReparos)
		mostrados := 0
		for _, pkg := range p.Pacotes {
			if len(pkg.Vulnerabilidades) == 0 {
				continue
			}
			if mostrados == 5 {
				break
			}
			mostrados++
			sev := pkg.SeveridadeMaxima
			if sev == "" {
				sev = "desconhecida"
			}
			fmt.Printf("   - [%s] %s@%s (%s): %d vulnerabilidade(s)\n", sev, pkg.Nome, pkg.Versao, pkg.Ecossistema, len(pkg.Vulnerabilidades))
			if pkg.VersaoSeguraSugerida != "" {
				fmt.Printf("     Versao segura sugerida: %s\n", pkg.VersaoSeguraSugerida)
				if pkg.ComandoAtualizacao != "" {
					fmt.Printf("     Comando: %s\n", pkg.ComandoAtualizacao)
				}
			} else {
				fmt.Println("     Sem correcao publicada (mitigacao generica disponivel no relatorio HTML/JSON).")
			}
		}
		if p.TotalPacotesVulneraveis > mostrados {
			fmt.Printf("   ... e mais %d pacote(s) vulneravel(is).\n", p.TotalPacotesVulneraveis-mostrados)
		}
		fmt.Println()
	}
}

func corSemaforo(s relatorio.Semaforo) string {
	switch s {
	case relatorio.Verde:
		return "\033[32m"
	case relatorio.Amarelo:
		return "\033[33m"
	case relatorio.Vermelho:
		return "\033[31m"
	case relatorio.Inconclusivo:
		return "\033[36m"
	default:
		return "\033[35m"
	}
}
