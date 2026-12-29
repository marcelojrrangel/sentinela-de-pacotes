package relatorio

import (
	"encoding/json"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestGerarSemPacotesInconclusivo(t *testing.T) {
	r := Gerar("meu-projeto", nil)
	if r.Semaforo != Inconclusivo {
		t.Errorf("esperado inconclusivo com 0 pacotes, obteve %s", r.Semaforo)
	}
	if r.TotalVulns != 0 {
		t.Errorf("esperado 0, obteve %d", r.TotalVulns)
	}
	if len(r.Pacotes) != 0 {
		t.Errorf("esperado 0 pacotes, obteve %d", len(r.Pacotes))
	}
}

func TestGerarListaVaziaInconclusivo(t *testing.T) {
	r := Gerar("meu-projeto", []PacoteResumo{})
	if r.Semaforo != Inconclusivo {
		t.Errorf("esperado inconclusivo com lista vazia, obteve %s", r.Semaforo)
	}
}

func TestGerarSemaforoVerde(t *testing.T) {
	pacotes := []PacoteResumo{
		{Nome: "lodash", Versao: "4.17.21", Ecossistema: "npm"},
	}
	r := Gerar("meu-projeto", pacotes)
	if r.Semaforo != Verde {
		t.Errorf("esperado verde com pacote sem vulnerabilidades, obteve %s", r.Semaforo)
	}
	if r.TotalVulns != 0 {
		t.Errorf("esperado 0, obteve %d", r.TotalVulns)
	}
}

func TestGerarSemaforoAmarelo(t *testing.T) {
	pacotes := []PacoteResumo{
		{Nome: "lodash", Versao: "4.17.20", Ecossistema: "npm",
			Vulnerabilidades: []VulnerabilidadeResumo{{ID: "GHSA-a", Sumario: "x"}}},
	}
	r := Gerar("meu-projeto", pacotes)
	if r.Semaforo != Amarelo {
		t.Errorf("esperado amarelo, obteve %s", r.Semaforo)
	}
	if r.TotalVulns != 1 {
		t.Errorf("esperado 1, obteve %d", r.TotalVulns)
	}
}

func TestGerarSemaforoVermelho(t *testing.T) {
	vulns := make([]VulnerabilidadeResumo, 11)
	for i := range vulns {
		vulns[i] = VulnerabilidadeResumo{ID: "GHSA-x", Sumario: "y"}
	}
	pacotes := []PacoteResumo{
		{Nome: "lodash", Versao: "4.17.20", Ecossistema: "npm", Vulnerabilidades: vulns},
	}
	r := Gerar("meu-projeto", pacotes)
	if r.Semaforo != Vermelho {
		t.Errorf("esperado vermelho, obteve %s", r.Semaforo)
	}
	if r.TotalVulns != 11 {
		t.Errorf("esperado 11, obteve %d", r.TotalVulns)
	}
}

func TestImprimirJSONValido(t *testing.T) {
	r := Gerar("p", []PacoteResumo{{Nome: "a", Versao: "1", Ecossistema: "npm"}})
	// Nao deve travar; apenas valida que o JSON e encodavel.
	if err := ImprimirJSON(r); err != nil {
		t.Fatal(err)
	}
}

func TestJSONInconclusivoSemPacotes(t *testing.T) {
	dados, err := json.Marshal(Gerar("p", nil))
	if err != nil {
		t.Fatal(err)
	}
	var saida map[string]any
	if err := json.Unmarshal(dados, &saida); err != nil {
		t.Fatal(err)
	}
	if saida["semaforo"] != string(Inconclusivo) {
		t.Errorf("semaforo no JSON = %v, esperado %q", saida["semaforo"], Inconclusivo)
	}
}

func TestComandoAtualizacaoPorEcossistema(t *testing.T) {
	casos := []struct {
		eco, pacote, versao string
		esperado            string
	}{
		{"npm", "lodash", "4.17.21", "npm install lodash@4.17.21"},
		{"PyPI", "requests", "2.31.0", "pip install requests==2.31.0"},
		{"NuGet", "Newtonsoft.Json", "13.0.3", "dotnet add package Newtonsoft.Json --version 13.0.3"},
		{"npm", "lodash", "", ""},
		{"desconhecido", "pkg", "1.0.0", ""},
	}
	for _, c := range casos {
		if got := ComandoAtualizacao(c.eco, c.pacote, c.versao); got != c.esperado {
			t.Errorf("ComandoAtualizacao(%q, %q, %q) = %q, esperado %q", c.eco, c.pacote, c.versao, got, c.esperado)
		}
	}
}

func TestComandoTipadoPorEcossistema(t *testing.T) {
	binNPM := "npm"
	if runtime.GOOS == "windows" {
		binNPM = "npm.cmd"
	}
	casos := []struct {
		eco, pacote, versao string
		bin                 string
		args                []string
		ok                  bool
	}{
		{"npm", "lodash", "4.17.21", binNPM, []string{"install", "lodash@4.17.21"}, true},
		{"PyPI", "requests", "2.31.0", "pip", []string{"install", "requests==2.31.0"}, true},
		{"pip", "requests", "2.31.0", "pip", []string{"install", "requests==2.31.0"}, true},
		{"NuGet", "Newtonsoft.Json", "13.0.3", "dotnet", []string{"add", "package", "Newtonsoft.Json", "--version", "13.0.3"}, true},
		{"dotnet", "Newtonsoft.Json", "13.0.3", "dotnet", []string{"add", "package", "Newtonsoft.Json", "--version", "13.0.3"}, true},
		{"npm", "lodash", "", "", nil, false},
		{"npm", "", "1.0.0", "", nil, false},
		{"desconhecido", "pkg", "1.0.0", "", nil, false},
	}
	for _, c := range casos {
		bin, args, ok := ComandoTipado(c.eco, c.pacote, c.versao)
		if ok != c.ok || bin != c.bin || !reflect.DeepEqual(args, c.args) {
			t.Errorf("ComandoTipado(%q, %q, %q) = (%q, %v, %v), esperado (%q, %v, %v)",
				c.eco, c.pacote, c.versao, bin, args, ok, c.bin, c.args, c.ok)
		}
	}
}

func TestBinarioNPMPorSO(t *testing.T) {
	if got := binarioNPM("windows"); got != "npm.cmd" {
		t.Errorf("binarioNPM(windows) = %q, esperado npm.cmd", got)
	}
	for _, goos := range []string{"linux", "darwin", ""} {
		if got := binarioNPM(goos); got != "npm" {
			t.Errorf("binarioNPM(%q) = %q, esperado npm", goos, got)
		}
	}
}

func TestComandoTipadoEspelhaStringDeExibicao(t *testing.T) {
	// ComandoTipado npm usa npm.cmd no Windows, mas os argumentos sao os
	// mesmos da string de exibicao; nos demais, bin+args reconstrói a string.
	casos := []struct{ eco, pacote, versao string }{
		{"npm", "lodash", "4.17.21"},
		{"pypi", "requests", "2.31.0"},
		{"nuget", "Newtonsoft.Json", "13.0.3"},
	}
	for _, c := range casos {
		bin, args, ok := ComandoTipado(c.eco, c.pacote, c.versao)
		if !ok {
			t.Fatalf("ComandoTipado(%q, ...) sem ok", c.eco)
		}
		exibicao := ComandoAtualizacao(c.eco, c.pacote, c.versao)
		reconstruido := strings.Join(append([]string{bin}, args...), " ")
		if c.eco == "npm" {
			reconstruido = "npm " + strings.Join(args, " ")
		}
		if reconstruido != exibicao {
			t.Errorf("tipado de %q = %q, exibicao = %q", c.eco, reconstruido, exibicao)
		}
	}
}

func TestGerarSugestaoReparoPorPacote(t *testing.T) {
	pacotes := []PacoteResumo{
		{
			Nome: "pkg", Versao: "1.0.0", Ecossistema: "npm",
			Vulnerabilidades: []VulnerabilidadeResumo{
				{ID: "GHSA-alta", Sumario: "a", Severidade: "alta", PontuacaoCVSS: 7.5, VersaoCorrigida: "1.2.0"},
				{ID: "GHSA-critica", Sumario: "b", Severidade: "critica", PontuacaoCVSS: 9.8, VersaoCorrigida: "1.3.0"},
			},
		},
	}
	r := Gerar("projeto", pacotes)
	p := r.Pacotes[0]
	if p.Versao != "1.0.0" {
		t.Errorf("versao atual inesperada: %q", p.Versao)
	}
	if p.VersaoSeguraSugerida != "1.3.0" {
		t.Errorf("versao segura sugerida = %q, esperado 1.3.0", p.VersaoSeguraSugerida)
	}
	if p.ComandoAtualizacao != "npm install pkg@1.3.0" {
		t.Errorf("comando inesperado: %q", p.ComandoAtualizacao)
	}
	if p.SemCorrecaoPublicada {
		t.Error("nao deveria marcar sem correcao publicada")
	}
	if p.SeveridadeMaxima != "critica" || p.PontuacaoMaximaCVSS != 9.8 {
		t.Errorf("severidade maxima inesperada: %+v", p)
	}
	if p.Vulnerabilidades[0].ID != "GHSA-critica" || p.Vulnerabilidades[1].ID != "GHSA-alta" {
		t.Errorf("vulnerabilidades nao ordenadas por severidade: %+v", p.Vulnerabilidades)
	}
}

func TestGerarSemCorrecaoPublicadaSugereMitigacao(t *testing.T) {
	pacotes := []PacoteResumo{
		{
			Nome: "pkg", Versao: "1.0.0", Ecossistema: "PyPI",
			Vulnerabilidades: []VulnerabilidadeResumo{{ID: "GHSA-sem-fix", Sumario: "x", Severidade: "media", PontuacaoCVSS: 5.3}},
		},
	}
	r := Gerar("projeto", pacotes)
	p := r.Pacotes[0]
	if !p.SemCorrecaoPublicada || p.VersaoSeguraSugerida != "" || p.ComandoAtualizacao != "" {
		t.Fatalf("package deveria ficar sem correcao publicada: %+v", p)
	}
	if p.Mitigacao != MitigacaoGenerica() {
		t.Errorf("mitigacao inesperada: %q", p.Mitigacao)
	}
	v := p.Vulnerabilidades[0]
	if !v.SemCorrecaoPublicada || v.Mitigacao != MitigacaoGenerica() {
		t.Errorf("vulnerabilidade sem mitigacao: %+v", v)
	}
}

func TestGerarOrdenaPacotesPorSeveridade(t *testing.T) {
	pacotes := []PacoteResumo{
		{Nome: "limpo", Versao: "1.0.0", Ecossistema: "npm"},
		{
			Nome: "baixo", Versao: "1.0.0", Ecossistema: "npm",
			Vulnerabilidades: []VulnerabilidadeResumo{{ID: "GHSA-low", Severidade: "baixa", PontuacaoCVSS: 3.1, VersaoCorrigida: "1.0.1"}},
		},
		{
			Nome: "critico", Versao: "1.0.0", Ecossistema: "PyPI",
			Vulnerabilidades: []VulnerabilidadeResumo{{ID: "GHSA-crit", Severidade: "critica", PontuacaoCVSS: 9.8, VersaoCorrigida: "2.0.0"}},
		},
	}
	r := Gerar("projeto", pacotes)
	if len(r.Pacotes) != 3 {
		t.Fatalf("esperado 3 pacotes, obteve %d", len(r.Pacotes))
	}
	if r.Pacotes[0].Nome != "critico" || r.Pacotes[1].Nome != "baixo" || r.Pacotes[2].Nome != "limpo" {
		t.Fatalf("ordem inesperada: %s, %s, %s", r.Pacotes[0].Nome, r.Pacotes[1].Nome, r.Pacotes[2].Nome)
	}
	top := r.TopReparos(1)
	if len(top) != 1 || top[0].Nome != "critico" {
		t.Fatalf("top reparos inesperado: %+v", top)
	}
	if got := r.TopReparos(10); len(got) != 2 {
		t.Errorf("esperado 2 reparos, obteve %d", len(got))
	}
}
