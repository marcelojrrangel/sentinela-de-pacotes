package corrigir

import (
	"reflect"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func TestPlanoSoEntraComVersaoSeguraSugerida(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "lodash", Versao: "4.17.20", Ecossistema: "npm", VersaoSeguraSugerida: "4.17.21"},
			{Nome: "sem-fix", Versao: "1.0.0", Ecossistema: "npm", VersaoSeguraSugerida: ""},
		},
	}
	inv := &inventario.Inventario{Projeto: "/proj"}
	plano := Plano(rel, inv, Opcoes{})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d: %+v", len(plano), plano)
	}
	if plano[0].Nome != "lodash" {
		t.Fatalf("nome inesperado: %s", plano[0].Nome)
	}
}

func TestPlanoMajorEDesconhecidaPulados(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "pkg-major", Versao: "1.0.0", Ecossistema: "npm", VersaoSeguraSugerida: "2.0.0"},
			{Nome: "pkg-desc", Versao: "1.0.0-alpha", Ecossistema: "npm", VersaoSeguraSugerida: "1.0.0"},
		},
	}
	plano := Plano(rel, nil, Opcoes{})
	if len(plano) != 2 {
		t.Fatalf("esperava 2 acoes, got %d", len(plano))
	}
	for _, a := range plano {
		if a.Decisao != DecisaoPuladoMajor {
			t.Errorf("acao %s: decisao=%s motivo=%s, esperava %s", a.Nome, a.Decisao, a.Motivo, DecisaoPuladoMajor)
		}
		if a.Bin == "" || len(a.Args) == 0 {
			t.Errorf("acao %s: esperava comando tipado preenchido mesmo quando pulado", a.Nome)
		}
	}
}

func TestPlanoIncluirMajorPermite(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "pkg-major", Versao: "1.0.0", Ecossistema: "npm", VersaoSeguraSugerida: "2.0.0"},
		},
	}
	plano := Plano(rel, nil, Opcoes{IncluirMajor: true})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d", len(plano))
	}
	if plano[0].Decisao != DecisaoAplicavel {
		t.Fatalf("decisao=%s motivo=%s", plano[0].Decisao, plano[0].Motivo)
	}
	if plano[0].Mudanca != "major" {
		t.Fatalf("mudanca=%s", plano[0].Mudanca)
	}
}

func TestPlanoNuGetTransitivoNaoSuportado(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "Newtonsoft.Json", Versao: "12.0.1", Ecossistema: "nuget", VersaoSeguraSugerida: "13.0.1"},
		},
	}
	inv := &inventario.Inventario{
		Projeto: "/proj",
		NuGet: []inventario.Pacote{
			{Nome: "Newtonsoft.Json", Versao: "12.0.1", Origem: "nuget", Tipo: "Transitive"},
		},
	}
	plano := Plano(rel, inv, Opcoes{})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d", len(plano))
	}
	a := plano[0]
	if a.Decisao != DecisaoNaoSuportado {
		t.Fatalf("decisao=%s motivo=%s", a.Decisao, a.Motivo)
	}
	if a.Motivo == "" {
		t.Fatalf("esperava motivo")
	}
}

func TestPlanoNuGetForaDeManifestoDiretoNaoSuportado(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "Newtonsoft.Json", Versao: "12.0.1", Ecossistema: "nuget", VersaoSeguraSugerida: "13.0.1"},
		},
	}
	// inventario sem o pacote (fora de manifesto direto conhecido)
	inv := &inventario.Inventario{Projeto: "/proj"}
	plano := Plano(rel, inv, Opcoes{})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d", len(plano))
	}
	if plano[0].Decisao != DecisaoNaoSuportado {
		t.Fatalf("decisao=%s motivo=%s", plano[0].Decisao, plano[0].Motivo)
	}
}

func TestPlanoNuGetDiretoAplicavel(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "Newtonsoft.Json", Versao: "13.0.1", Ecossistema: "nuget", VersaoSeguraSugerida: "13.0.3"},
		},
	}
	inv := &inventario.Inventario{
		Projeto: "/proj",
		NuGet: []inventario.Pacote{
			{Nome: "Newtonsoft.Json", Versao: "13.0.1", Origem: "nuget", Tipo: "Direct"},
		},
	}
	plano := Plano(rel, inv, Opcoes{})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d", len(plano))
	}
	a := plano[0]
	if a.Decisao != DecisaoAplicavel {
		t.Fatalf("decisao=%s motivo=%s", a.Decisao, a.Motivo)
	}
	if a.Mudanca != "patch" {
		t.Fatalf("mudanca=%s", a.Mudanca)
	}
	if a.Bin != "dotnet" {
		t.Fatalf("bin=%s", a.Bin)
	}
	esperadoArgs := []string{"add", "package", "Newtonsoft.Json", "--version", "13.0.3"}
	if !reflect.DeepEqual(a.Args, esperadoArgs) {
		t.Fatalf("args=%v", a.Args)
	}
}

func TestPlanoValidaNomeEVersao(t *testing.T) {
	casos := []struct {
		nome  string
		de    string
		para  string
	}{
		{"pkg ruim", "1.0.0", "1.0.1"},
		{"pkg;rm", "1.0.0", "1.0.1"},
		{"pkg", "1.0.0;rm", "1.0.1"},
		{"pkg", "1.0.0", "1.0.1\n"},
		{"pkg", "1.0.0", "1.0.1|whoami"},
		{"pkg$(x)", "1.0.0", "1.0.1"},
	}
	for _, c := range casos {
		rel := &relatorio.Relatorio{
			Projeto: "/proj",
			Pacotes: []relatorio.PacoteResumo{
				{Nome: c.nome, Versao: c.de, Ecossistema: "npm", VersaoSeguraSugerida: c.para},
			},
		}
		plano := Plano(rel, nil, Opcoes{IncluirMajor: true})
		if len(plano) != 1 {
			t.Fatalf("caso %+v: esperava 1 acao, got %d", c, len(plano))
		}
		if plano[0].Decisao != DecisaoNaoSuportado {
			t.Fatalf("caso %+v: decisao=%s motivo=%s", c, plano[0].Decisao, plano[0].Motivo)
		}
		if plano[0].Motivo == "" {
			t.Fatalf("caso %+v: esperava motivo", c)
		}
	}
}

func TestPlanoNpmAplicavelComComandoTipado(t *testing.T) {
	rel := &relatorio.Relatorio{
		Projeto: "/proj",
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "lodash", Versao: "4.17.20", Ecossistema: "npm", VersaoSeguraSugerida: "4.17.21"},
		},
	}
	plano := Plano(rel, &inventario.Inventario{Projeto: "/proj"}, Opcoes{})
	if len(plano) != 1 {
		t.Fatalf("esperava 1 acao, got %d", len(plano))
	}
	a := plano[0]
	if a.Decisao != DecisaoAplicavel {
		t.Fatalf("decisao=%s motivo=%s", a.Decisao, a.Motivo)
	}
	if a.Mudanca != "patch" {
		t.Fatalf("mudanca=%s", a.Mudanca)
	}
	if a.Bin == "" || len(a.Args) == 0 {
		t.Fatalf("comando tipado vazio: bin=%q args=%v", a.Bin, a.Args)
	}
	// Args deve conter o pacote@versao
	achou := false
	for _, arg := range a.Args {
		if arg == "lodash@4.17.21" {
			achou = true
		}
	}
	if !achou {
		t.Fatalf("args nao contem alvo esperado: %v", a.Args)
	}
}
