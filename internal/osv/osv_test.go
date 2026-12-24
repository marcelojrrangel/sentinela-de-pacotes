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
