package main

import (
	"context"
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
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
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
		fmt.Printf("Sentinela de Pacotes - painel web em http://%s\n", servidor.Addr)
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
	jsonSaida := fs.Bool("json", false, "imprime o plano (ou comparativo) em JSON")
	aplicar := fs.Bool("aplicar", false, "aplica as correcoes do plano (padrao: dry-run)")
	forcar := fs.Bool("forcar", false, "ignora arvore git suja ao aplicar")
	htmlSaida := fs.String("html", "", "arquivo de saida para relatorio HTML do comparativo")
	recursivo := fs.Bool("recursivo", false, "varre recursivamente a raiz e corrige projeto a projeto")
	fs.Parse(args)

	if *projeto == "" {
		fmt.Fprintln(os.Stderr, "erro: informe -projeto <caminho>")
		os.Exit(2)
	}

	client := osv.NewClient()

	if *recursivo {
		executarCorrigirRecursivo(*projeto, client, *incluirMajor, *aplicar, *forcar, *jsonSaida, *htmlSaida)
		return
	}

	inv, err := inventario.Ler(*projeto)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao ler inventario: %v\n", err)
		os.Exit(1)
	}

	resultado, err := analise.Analisar(*projeto, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao analisar projeto: %v\n", err)
		os.Exit(1)
	}
	for _, aviso := range resultado.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	plano := corrigir.Plano(resultado.Relatorio, inv, corrigir.Opcoes{IncluirMajor: *incluirMajor})

	if !*aplicar {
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
		return
	}

	resExec, errExec := corrigir.Executar(context.Background(), plano, corrigir.OpcoesExec{Forcar: *forcar})
	if errExec != nil {
		// Bloqueio da guarda Git: nenhum comando de correcao foi executado.
		if *jsonSaida {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"erro":       errExec.Error(),
				"resultados": resExec,
			})
		} else {
			fmt.Fprintf(os.Stderr, "erro: %v\n", errExec)
		}
		os.Exit(2)
	}

	depois, err := analise.Analisar(*projeto, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro ao reanalisar projeto apos correcao: %v\n", err)
		os.Exit(1)
	}
	for _, aviso := range depois.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	comparativo := corrigir.Comparar(resultado.Relatorio, depois.Relatorio, resExec.Acoes)

	if *htmlSaida != "" {
		relHTML := corrigir.RelatorioCorrecao{
			Titulo:   "Sentinela de Pacotes - Relatorio de Correcao",
			Projetos: []corrigir.ProjetoCorrecao{corrigir.ProjetoCorrecaoDeComparativo("", *projeto, comparativo)},
		}
		pagina, err := corrigir.GerarHTML(relHTML)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar HTML: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*htmlSaida, []byte(pagina), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gravar HTML em %s: %v\n", *htmlSaida, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Relatorio HTML gravado em: %s\n", *htmlSaida)
	}

	if *jsonSaida {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(comparativo); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
	} else {
		imprimirComparativoCorrigir(comparativo)
	}

	for _, a := range resExec.Acoes {
		if a.Status == corrigir.StatusErro {
			os.Exit(1)
		}
	}
}

func executarCorrigirRecursivo(raiz string, client *osv.Cliente, incluirMajor, aplicar, forcar, jsonSaida bool, htmlSaida string) {
	var ultimoAtual string
	var totalProjetos int
	var mostrouProgresso bool
	antes, err := analise.AnalisarRaiz(raiz, client, func(p analise.Progresso) {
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
	for _, aviso := range antes.Avisos {
		fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
	}

	type resultadoProjeto struct {
		Nome        string                 `json:"nome"`
		Caminho     string                 `json:"caminho"`
		Plano       []corrigir.Acao        `json:"plano,omitempty"`
		Comparativo *corrigir.Comparativo  `json:"comparativo,omitempty"`
		Erro        string                 `json:"erro,omitempty"`
	}

	var resultados []resultadoProjeto
	var projetosHTML []corrigir.ProjetoCorrecao
	houveErro := false

	for _, p := range antes.Projetos {
		rp := resultadoProjeto{Nome: p.Nome, Caminho: p.Caminho}
		if p.Erro != "" {
			rp.Erro = "analise inicial falhou: " + p.Erro
			resultados = append(resultados, rp)
			projetosHTML = append(projetosHTML, corrigir.ProjetoCorrecao{Nome: p.Nome, Caminho: p.Caminho, Erro: rp.Erro})
			houveErro = true
			fmt.Fprintf(os.Stderr, "aviso: pulando %s: %s\n", p.Caminho, p.Erro)
			continue
		}

		relAntes := relatorioDeProjetoVarredura(p)
		inv, err := inventario.Ler(p.Caminho)
		if err != nil {
			rp.Erro = "erro ao ler inventario: " + err.Error()
			resultados = append(resultados, rp)
			projetosHTML = append(projetosHTML, corrigir.ProjetoCorrecao{Nome: p.Nome, Caminho: p.Caminho, Erro: rp.Erro, SemaforoAntes: p.Semaforo, VulnsAntes: p.TotalVulnerabilidades, PacotesVulneraveisAntes: p.TotalPacotesVulneraveis})
			houveErro = true
			fmt.Fprintf(os.Stderr, "aviso: %s: %v\n", p.Caminho, err)
			continue
		}

		plano := corrigir.Plano(relAntes, inv, corrigir.Opcoes{IncluirMajor: incluirMajor})
		rp.Plano = plano

		if !aplicar {
			resultados = append(resultados, rp)
			if !jsonSaida {
				fmt.Printf("\n== Projeto: %s ==\n", p.Caminho)
				imprimirPlanoCorrigir(plano)
			}
			continue
		}

		resExec, errExec := corrigir.Executar(context.Background(), plano, corrigir.OpcoesExec{Forcar: forcar})
		if errExec != nil {
			// Bloqueio global do projeto (ex: git sujo). Registra e segue para proximo projeto.
			comp := corrigir.Comparar(relAntes, relAntes, resExec.Acoes)
			rp.Comparativo = &comp
			rp.Erro = errExec.Error()
			resultados = append(resultados, rp)
			projetosHTML = append(projetosHTML, corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp))
			houveErro = true
			fmt.Fprintf(os.Stderr, "aviso: %s: %v\n", p.Caminho, errExec)
			continue
		}

		depoisRes, err := analise.Analisar(p.Caminho, client)
		if err != nil {
			rp.Erro = "erro ao reanalisar apos correcao: " + err.Error()
			comp := corrigir.Comparar(relAntes, nil, resExec.Acoes)
			rp.Comparativo = &comp
			resultados = append(resultados, rp)
			projetosHTML = append(projetosHTML, corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp))
			houveErro = true
			fmt.Fprintf(os.Stderr, "aviso: %s: %v\n", p.Caminho, err)
			continue
		}
		for _, aviso := range depoisRes.Avisos {
			fmt.Fprintf(os.Stderr, "aviso: %s\n", aviso)
		}

		comp := corrigir.Comparar(relAntes, depoisRes.Relatorio, resExec.Acoes)
		rp.Comparativo = &comp
		resultados = append(resultados, rp)
		projetosHTML = append(projetosHTML, corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp))

		for _, a := range resExec.Acoes {
			if a.Status == corrigir.StatusErro {
				houveErro = true
				break
			}
		}

		if !jsonSaida {
			fmt.Printf("\n== Projeto: %s ==\n", p.Caminho)
			imprimirComparativoCorrigir(comp)
		}
	}

	if aplicar && htmlSaida != "" {
		relHTML := corrigir.RelatorioCorrecao{
			Titulo:   "Sentinela de Pacotes - Relatorio de Correcao (recursivo)",
			Projetos: projetosHTML,
		}
		pagina, err := corrigir.GerarHTML(relHTML)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar HTML: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(htmlSaida, []byte(pagina), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gravar HTML em %s: %v\n", htmlSaida, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Relatorio HTML gravado em: %s\n", htmlSaida)
	}

	if jsonSaida {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(resultados); err != nil {
			fmt.Fprintf(os.Stderr, "erro ao gerar JSON: %v\n", err)
			os.Exit(1)
		}
	}

	if houveErro {
		os.Exit(1)
	}
}

func relatorioDeProjetoVarredura(p analise.ProjetoVarredura) *relatorio.Relatorio {
	pacotes := append([]relatorio.PacoteResumo(nil), p.Pacotes...)
	return &relatorio.Relatorio{
		Projeto:    p.Caminho,
		Semaforo:   p.Semaforo,
		Pacotes:    pacotes,
		TotalVulns: p.TotalVulnerabilidades,
	}
}

func imprimirPlanoCorrigir(plano []corrigir.Acao) {
	fmt.Println("Sentinela de Pacotes - Plano de correcao (dry-run)")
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

func imprimirComparativoCorrigir(c corrigir.Comparativo) {
	fmt.Println("Sentinela de Pacotes - Correcao aplicada (antes/depois)")
	fmt.Printf("Semaforo: %s -> %s\n", c.SemaforoAntes, c.SemaforoDepois)
	fmt.Printf("Vulnerabilidades: %d -> %d (delta %d)\n", totalVulnsRel(c.Antes), totalVulnsRel(c.Depois), c.DeltaVulns)
	fmt.Printf("Pacotes vulneraveis: %d -> %d (delta %d)\n", pacotesVulneraveisRel(c.Antes), pacotesVulneraveisRel(c.Depois), c.DeltaPacotesVulneraveis)

	aplicadas, erros, puladas, bloqueadas := 0, 0, 0, 0
	for _, r := range c.Resultados {
		switch r.Status {
		case corrigir.StatusAplicado:
			aplicadas++
		case corrigir.StatusErro:
			erros++
		case corrigir.StatusBloqueado:
			bloqueadas++
		default:
			puladas++
		}
	}
	fmt.Printf("Acoes: %d (aplicadas=%d erros=%d puladas=%d bloqueadas=%d)\n\n", len(c.Resultados), aplicadas, erros, puladas, bloqueadas)

	for i, r := range c.Resultados {
		fmt.Printf("%d. [%s] %s@%s -> %s (%s)\n", i+1, r.Status, r.Acao.Nome, r.Acao.De, r.Acao.Para, r.Acao.Ecossistema)
		if r.Mensagem != "" {
			fmt.Printf("   Mensagem: %s\n", r.Mensagem)
		}
	}
}

func totalVulnsRel(r *relatorio.Relatorio) int {
	if r == nil {
		return 0
	}
	return r.TotalVulns
}

func pacotesVulneraveisRel(r *relatorio.Relatorio) int {
	if r == nil {
		return 0
	}
	n := 0
	for _, p := range r.Pacotes {
		if len(p.Vulnerabilidades) > 0 {
			n++
		}
	}
	return n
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
	fmt.Printf("%sSentinela de Pacotes - Varredura recursiva: %s%s\n", corGeral, v.Raiz, reset)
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
