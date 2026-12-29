package corrigir

import (
	"strings"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func TestGerarHTML_EscapaXSSMostraDeltasEStatus(t *testing.T) {
	antes := &relatorio.Relatorio{
		Projeto:  "proj/<x>",
		Semaforo: relatorio.Vermelho,
		TotalVulns: 5,
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "a", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "GO-1"}}},
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "GO-2"}}},
		},
	}
	depois := &relatorio.Relatorio{
		Projeto:  "proj/<x>",
		Semaforo: relatorio.Amarelo,
		TotalVulns: 2,
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "GO-2"}}},
		},
	}
	comp := Comparar(antes, depois, []ResultadoAcao{
		{
			Acao:     Acao{Nome: "pkg<script>", Ecossistema: "npm", De: "1.0.0", Para: "1.1.0", Mudanca: "minor", Bin: "npm", Args: []string{"install", "pkg@1.1.0"}},
			Status:   StatusAplicado,
			Mensagem: "ok <b>feito</b>",
		},
		{
			Acao:   Acao{Nome: "lib", Ecossistema: "pypi", De: "2.0.0", Para: "3.0.0", Mudanca: "major", Motivo: "mudanca major exige confirmacao <img onerror=x>"},
			Status: StatusPulado,
			// Mensagem vazia para exercitar fallback para Motivo (que contem payload XSS).
		},
		{
			Acao:   Acao{Nome: "bad", Ecossistema: "nuget", De: "0.1.0", Para: "0.2.0", Mudanca: "minor", Bin: "dotnet", Args: []string{"add", "package", "bad", "--version", "0.2.0"}},
			Status: StatusErro,
			Mensagem: "falha <script>alert(1)</script>",
		},
		{
			Acao:   Acao{Nome: "transitivo", Ecossistema: "nuget", De: "1.0.0", Para: "1.2.0", Mudanca: "minor", Motivo: "pacote transitivo"},
			Status: StatusNaoSuportado,
			Mensagem: "nao suportado",
		},
		{
			Acao:   Acao{Nome: "bloq", Ecossistema: "npm", De: "1.0.0", Para: "1.0.1", Mudanca: "patch", Bin: "npm", Args: []string{"install", "bloq@1.0.1"}},
			Status: StatusBloqueado,
			Mensagem: "bloqueado: arvore git suja",
		},
	})

	html, err := GerarHTML(RelatorioCorrecao{
		Titulo:   "Relatorio <Teste>",
		GeradoEm: "2026-01-02 03:04:05",
		Projetos: []ProjetoCorrecao{ProjetoCorrecaoDeComparativo("Projeto <X>", "/tmp/proj<x>", comp)},
	})
	if err != nil {
		t.Fatalf("GerarHTML retornou erro: %v", err)
	}

	// XSS: conteudo malicioso nao deve aparecer sem escape.
	proibidos := []string{
		"<script>", "</script>", "<img onerror=x>", "<b>feito</b>",
	}
	for _, p := range proibidos {
		if strings.Contains(html, p) {
			t.Fatalf("HTML contem conteudo nao escapado %q:\n%s", p, html)
		}
	}
	// Versoes escapadas devem aparecer.
	esperadosEscapados := []string{
		"&lt;script&gt;", "&lt;b&gt;feito&lt;/b&gt;",
		"Projeto &lt;X&gt;", "Relatorio &lt;Teste&gt;", "/tmp/proj&lt;x&gt;",
		"pkg&lt;script&gt;",
		"&lt;img",
	}
	for _, e := range esperadosEscapados {
		if !strings.Contains(html, e) {
			t.Fatalf("HTML nao contem esperado escapado %q", e)
		}
	}

	// Deltas e semaforos.
	esperados := []string{
		"vermelho", "amarelo",
		"5", "2", "(-3)", // vulns antes/depois/delta
		"(-1)", // pacotes vulneraveis delta (2->1)
		"antes -&gt; depois",
		"aplicado", "pulado", "erro", "nao-suportado", "bloqueado",
		"npm install pkg@1.1.0",
		"dotnet add package bad --version 0.2.0",
		"mudanca major exige confirmacao",
		"bloqueado: arvore git suja",
		"2026-01-02 03:04:05",
	}
	for _, e := range esperados {
		if !strings.Contains(html, e) {
			t.Fatalf("HTML nao contem %q", e)
		}
	}
}

func TestGerarHTML_ListaProjetos(t *testing.T) {
	compA := Comparar(
		&relatorio.Relatorio{Projeto: "a", Semaforo: relatorio.Amarelo, TotalVulns: 2, Pacotes: []relatorio.PacoteResumo{{Nome: "x", Versao: "1", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V1"}}}}},
		&relatorio.Relatorio{Projeto: "a", Semaforo: relatorio.Verde, TotalVulns: 0, Pacotes: []relatorio.PacoteResumo{}},
		[]ResultadoAcao{{Acao: Acao{Nome: "x", Ecossistema: "npm", De: "1", Para: "2", Mudanca: "major", Bin: "npm", Args: []string{"install", "x@2"}}, Status: StatusAplicado, Mensagem: "ok"}},
	)
	compB := Comparar(
		&relatorio.Relatorio{Projeto: "b", Semaforo: relatorio.Vermelho, TotalVulns: 11, Pacotes: []relatorio.PacoteResumo{{Nome: "y", Versao: "1", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V2"}}}}},
		&relatorio.Relatorio{Projeto: "b", Semaforo: relatorio.Vermelho, TotalVulns: 11, Pacotes: []relatorio.PacoteResumo{{Nome: "y", Versao: "1", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V2"}}}}},
		[]ResultadoAcao{{Acao: Acao{Nome: "y", Ecossistema: "npm", De: "1", Para: "2", Mudanca: "major", Motivo: "major"}, Status: StatusPulado, Mensagem: "acao nao aplicavel: pulado-major"}},
	)

	html, err := GerarHTML(RelatorioCorrecao{
		GeradoEm: "2026-01-01 00:00:00",
		Projetos: []ProjetoCorrecao{
			ProjetoCorrecaoDeComparativo("proj-a", "/raiz/a", compA),
			ProjetoCorrecaoDeComparativo("proj-b", "/raiz/b", compB),
		},
	})
	if err != nil {
		t.Fatalf("GerarHTML retornou erro: %v", err)
	}

	for _, e := range []string{"proj-a", "proj-b", "/raiz/a", "/raiz/b", "(-2)", "(0)", "Sentinela de Pacotes - Relatorio de Correcao"} {
		if !strings.Contains(html, e) {
			t.Fatalf("HTML nao contem %q", e)
		}
	}
	// Deve conter dois cards/projetos.
	if strings.Count(html, "<div class=\"card\">") != 2 {
		t.Fatalf("esperava 2 cards, html:\n%s", html)
	}
}
