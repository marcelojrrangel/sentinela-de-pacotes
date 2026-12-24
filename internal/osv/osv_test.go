package osv

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMapearInventario(t *testing.T) {
	npm := []PacoteInventario{{Nome: "lodash", Versao: "4.17.21"}}
	python := []PacoteInventario{{Nome: "requests", Versao: "2.28.1"}}
	nuget := []PacoteInventario{{Nome: "Newtonsoft.Json", Versao: "13.0.1"}}

	out := MapearInventario(npm, python, nuget)

	if len(out) != 3 {
		t.Fatalf("esperado 3, obteve %d", len(out))
	}
	if out[0].Ecossistema != "npm" || out[0].Nome != "lodash" || out[0].Versao != "4.17.21" {
		t.Errorf("npm inesperado: %+v", out[0])
	}
	if out[1].Ecossistema != "PyPI" || out[1].Nome != "requests" || out[1].Versao != "2.28.1" {
		t.Errorf("python inesperado: %+v", out[1])
	}
	if out[2].Ecossistema != "NuGet" || out[2].Nome != "Newtonsoft.Json" || out[2].Versao != "13.0.1" {
		t.Errorf("nuget inesperado: %+v", out[2])
	}
}

func TestMapearInventarioCompativelSemNuGet(t *testing.T) {
	out := MapearInventario([]PacoteInventario{{Nome: "lodash", Versao: "4.17.21"}}, nil)
	if len(out) != 1 || out[0].Ecossistema != "npm" {
		t.Fatalf("mapeamento sem nuget inesperado: %+v", out)
	}
}

func TestConsultarBatchSemVulnerabilidades(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			t.Errorf("caminho inesperado: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"results":[{"vulns":[]},{"vulns":[]}]}`))
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	pacotes := []PacoteOSV{
		{Ecossistema: "npm", Nome: "lodash", Versao: "4.17.20"},
		{Ecossistema: "PyPI", Nome: "requests", Versao: "2.28.0"},
	}

	vulns, err := c.ConsultarBatch(pacotes)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 {
		t.Fatalf("esperado 2 resultados, obteve %d", len(vulns))
	}
	if len(vulns[0]) != 0 || len(vulns[1]) != 0 {
		t.Errorf("esperado sem vulnerabilidades: %+v", vulns)
	}
}

func TestConsultarBatchComVulnerabilidade(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("requisicao inesperada: %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Queries []struct {
				Pacote struct {
					Ecossistema string `json:"ecosystem"`
					Nome        string `json:"name"`
				} `json:"package"`
				Versao string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(body.Queries) != 2 {
			t.Errorf("esperado 2 queries, obteve %d", len(body.Queries))
		} else {
			q := body.Queries[0]
			if q.Pacote.Ecossistema != "npm" || q.Pacote.Nome != "lodash" || q.Versao != "4.17.20" {
				t.Errorf("query 0 sem nome/ecossistema/versao corretos: %+v", q)
			}
			q1 := body.Queries[1]
			if q1.Pacote.Ecossistema != "PyPI" || q1.Pacote.Nome != "requests" || q1.Versao != "2.28.0" {
				t.Errorf("query 1 sem nome/ecossistema/versao corretos: %+v", q1)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-xxxx"}]},{"vulns":[]}]}`))
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	pacotes := []PacoteOSV{
		{Ecossistema: "npm", Nome: "lodash", Versao: "4.17.20"},
		{Ecossistema: "PyPI", Nome: "requests", Versao: "2.28.0"},
	}
	vulns, err := c.ConsultarBatch(pacotes)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 || len(vulns[0]) != 1 {
		t.Fatalf("esperado 2 resultados com 1 vulnerabilidade no primeiro, obteve %+v", vulns)
	}
	if vulns[0][0].ID != "GHSA-xxxx" {
		t.Errorf("id inesperado: %s", vulns[0][0].ID)
	}
}

func TestBuscarSumariosViaGetECache(t *testing.T) {
	chamadas := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("metodo inesperado: %s", r.Method)
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		if id == r.URL.Path {
			t.Errorf("caminho inesperado: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		chamadas[id]++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"summary":"resumo de %s"}`, id, id)
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	ids := []string{"GHSA-a", "GHSA-b", "GHSA-a", ""}
	sumarios, err := c.BuscarSumarios(ids)
	if err != nil {
		t.Fatal(err)
	}
	if sumarios["GHSA-a"] != "resumo de GHSA-a" || sumarios["GHSA-b"] != "resumo de GHSA-b" {
		t.Fatalf("sumarios inesperados: %+v", sumarios)
	}
	if len(sumarios) != 2 {
		t.Errorf("esperado 2 sumarios unicos, obteve %d", len(sumarios))
	}
	if chamadas["GHSA-a"] != 1 || chamadas["GHSA-b"] != 1 || len(chamadas) != 2 {
		t.Fatalf("esperado 1 GET por ID unico, obteve %+v", chamadas)
	}

	// Segunda consulta usa o cache em memoria e nao faz novas requisicoes.
	sumarios2, err := c.BuscarSumarios([]string{"GHSA-a", "GHSA-b", "GHSA-c"})
	if err != nil {
		t.Fatal(err)
	}
	if sumarios2["GHSA-c"] != "resumo de GHSA-c" {
		t.Errorf("sumario de GHSA-c ausente: %+v", sumarios2)
	}
	if chamadas["GHSA-a"] != 1 || chamadas["GHSA-b"] != 1 || chamadas["GHSA-c"] != 1 {
		t.Fatalf("cache nao reutilizado: %+v", chamadas)
	}
}

func TestBuscarSumariosErroHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nao encontrado", http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	sumarios, err := c.BuscarSumarios([]string{"GHSA-inexistente"})
	if err == nil {
		t.Fatal("esperado erro para resposta 404")
	}
	if sumarios["GHSA-inexistente"] != "" {
		t.Errorf("esperado sumario vazio em erro, obteve %q", sumarios["GHSA-inexistente"])
	}
}

func TestBuscarDetalhesComAffectedESeverity(t *testing.T) {
	chamadas := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chamadas++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"id": "GHSA-detalhe",
			"summary": "resumo detalhado",
			"severity": [{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected": [{
				"package": {"ecosystem":"npm","name":"lodash"},
				"ranges": [{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]
			}]
		}`)
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	detalhes, err := c.BuscarDetalhes([]string{"GHSA-detalhe"})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := detalhes["GHSA-detalhe"]
	if !ok {
		t.Fatalf("detalhe ausente: %+v", detalhes)
	}
	if d.Summary != "resumo detalhado" || len(d.Affected) != 1 || len(d.Severity) != 1 {
		t.Fatalf("detalhe inesperado: %+v", d)
	}
	if got := ExtrairVersaoCorrigida(d, "npm", "lodash", "4.17.20"); got != "4.17.21" {
		t.Errorf("versao corrigida = %q, esperado 4.17.21", got)
	}

	if _, err := c.BuscarDetalhes([]string{"GHSA-detalhe"}); err != nil {
		t.Fatal(err)
	}
	if chamadas != 1 {
		t.Errorf("cache nao reutilizado: %d chamadas", chamadas)
	}
}

func TestExtrairVersaoCorrigidaEventosFixed(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		ID: "GHSA-fix",
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "npm", Nome: "lodash"},
				Ranges: []RangeAfetado{
					{
						Tipo: "SEMVER",
						Eventos: []EventoRange{
							{Introduced: "0"},
							{Fixed: "4.17.21"},
						},
					},
				},
			},
		},
	}

	if got := ExtrairVersaoCorrigida(detalhe, "npm", "lodash", "4.17.20"); got != "4.17.21" {
		t.Fatalf("esperado 4.17.21, obteve %q", got)
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "lodash", "4.17.21"); got != "" {
		t.Errorf("versao ja corrigida nao deveria ter sugestao, obteve %q", got)
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "express", "4.17.20"); got != "" {
		t.Errorf("pacote diferente nao deveria casar, obteve %q", got)
	}
	if got := ExtrairVersaoCorrigida(detalhe, "PyPI", "lodash", "4.17.20"); got != "" {
		t.Errorf("ecossistema diferente nao deveria casar, obteve %q", got)
	}
}

func TestExtrairVersaoCorrigidaSemFixed(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "npm", Nome: "pacote-sem-fix"},
				Ranges: []RangeAfetado{
					{Tipo: "SEMVER", Eventos: []EventoRange{{Introduced: "0"}, {LastAffected: "1.2.3"}}},
				},
			},
		},
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "pacote-sem-fix", "1.0.0"); got != "" {
		t.Fatalf("esperado sem correcao, obteve %q", got)
	}
}

func TestExtrairVersaoCorrigidaMultiplosRanges(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "npm", Nome: "pkg"},
				Ranges: []RangeAfetado{
					{
						Tipo: "SEMVER",
						Eventos: []EventoRange{
							{Introduced: "0"},
							{Fixed: "1.5.1"},
							{Introduced: "2.0.0"},
							{Fixed: "2.3.4"},
						},
					},
				},
			},
		},
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "pkg", "2.0.0"); got != "2.3.4" {
		t.Fatalf("ramo 2.x: esperado 2.3.4, obteve %q", got)
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "pkg", "1.0.0"); got != "1.5.1" {
		t.Fatalf("ramo 1.x: esperado 1.5.1, obteve %q", got)
	}
}

func TestExtrairVersaoCorrigidaEvitaFixaAindaAfetadaPorOutroRange(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "npm", Nome: "pkg"},
				Ranges: []RangeAfetado{
					{
						Tipo: "SEMVER",
						Eventos: []EventoRange{
							{Introduced: "0"},
							{Fixed: "2.0.0"},
						},
					},
					{
						Tipo: "SEMVER",
						Eventos: []EventoRange{
							{Introduced: "1.5.0"},
							{Fixed: "2.5.0"},
						},
					},
				},
			},
		},
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "pkg", "1.6.0"); got != "2.5.0" {
		t.Fatalf("esperado 2.5.0 (2.0.0 ainda afetado pelo segundo range), obteve %q", got)
	}
}

func TestExtrairVersaoCorrigidaPyPINormalizaNomeEVersao(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "PyPI", Nome: "My_Package"},
				Ranges: []RangeAfetado{
					{
						Tipo: "ECOSYSTEM",
						Eventos: []EventoRange{
							{Introduced: "0"},
							{Fixed: "2.31.0"},
						},
					},
				},
			},
		},
	}
	if got := ExtrairVersaoCorrigida(detalhe, "PyPI", "my-package", "2.28.1"); got != "2.31.0" {
		t.Fatalf("esperado 2.31.0, obteve %q", got)
	}
}

func TestExtrairVersaoCorrigidaIgnoraRangeGit(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Affected: []Afetado{
			{
				Pacote: PacoteAfetado{Ecossistema: "npm", Nome: "pkg"},
				Ranges: []RangeAfetado{
					{
						Tipo: "GIT",
						Eventos: []EventoRange{
							{Introduced: "0"},
							{Fixed: "abcdef1234567890"},
						},
					},
				},
			},
		},
	}
	if got := ExtrairVersaoCorrigida(detalhe, "npm", "pkg", "1.0.0"); got != "" {
		t.Fatalf("range GIT nao deveria gerar versao corrigida, obteve %q", got)
	}
}

func TestClassificarSeveridadeCVSS(t *testing.T) {
	detalhe := VulnerabilidadeDetalhe{
		Severity: []Severidade{
			{Tipo: "CVSS_V3", Pontuacao: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
	}
	sev := ClassificarSeveridade(detalhe)
	if !sev.TemCVSS || sev.Pontuacao != 9.8 || sev.Rotulo != "critica" || sev.Nivel != 4 {
		t.Fatalf("classificacao inesperada: %+v", sev)
	}
}

func TestClassificarSeveridadeCVSS2EFallback(t *testing.T) {
	sev2 := ClassificarSeveridade(VulnerabilidadeDetalhe{
		Severity: []Severidade{{Tipo: "CVSS_V2", Pontuacao: "CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C"}},
	})
	if !sev2.TemCVSS || sev2.Pontuacao != 10.0 || sev2.Rotulo != "critica" {
		t.Fatalf("CVSS v2 inesperado: %+v", sev2)
	}

	sev4 := ClassificarSeveridade(VulnerabilidadeDetalhe{
		Severity: []Severidade{{Tipo: "CVSS_V4", Pontuacao: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"}},
	})
	if !sev4.TemCVSS || sev4.Pontuacao != 10.0 || sev4.Rotulo != "critica" {
		t.Fatalf("CVSS v4 inesperado: %+v", sev4)
	}

	fallback := ClassificarSeveridade(VulnerabilidadeDetalhe{
		DatabaseSpecific: map[string]json.RawMessage{"severity": json.RawMessage(`"HIGH"`)},
	})
	if fallback.TemCVSS || fallback.Rotulo != "alta" || fallback.Nivel != 3 {
		t.Fatalf("fallback inesperado: %+v", fallback)
	}

	numerico, vetor, ok := PontuacaoCVSS("7.5")
	if !ok || numerico != 7.5 || vetor != "" {
		t.Fatalf("pontuacao numerica inesperada: %v %q %v", numerico, vetor, ok)
	}
}
