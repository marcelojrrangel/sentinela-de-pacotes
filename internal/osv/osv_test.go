package osv

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMapearInventario(t *testing.T) {
	npm := []PacoteInventario{{Nome: "lodash", Versao: "4.17.21"}}
	python := []PacoteInventario{{Nome: "requests", Versao: "2.28.1"}}

	out := MapearInventario(npm, python)

	if len(out) != 2 {
		t.Fatalf("esperado 2, obteve %d", len(out))
	}
	if out[0].Ecossistema != "npm" || out[0].Nome != "lodash" || out[0].Versao != "4.17.21" {
		t.Errorf("npm inesperado: %+v", out[0])
	}
	if out[1].Ecossistema != "PyPI" || out[1].Nome != "requests" || out[1].Versao != "2.28.1" {
		t.Errorf("python inesperado: %+v", out[1])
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
		if len(body.Queries) != 1 {
			t.Errorf("esperado 1 query, obteve %d", len(body.Queries))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-xxxx","sumario":"exemplo de vulnerabilidade"}]}]}`))
	}))
	defer srv.Close()

	c := NewClient()
	c.BaseURL = srv.URL

	pacotes := []PacoteOSV{{Ecossistema: "npm", Nome: "lodash", Versao: "4.17.20"}}
	vulns, err := c.ConsultarBatch(pacotes)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || len(vulns[0]) != 1 {
		t.Fatalf("esperado 1 vulnerabilidade, obteve %+v", vulns)
	}
	if vulns[0][0].ID != "GHSA-xxxx" {
		t.Errorf("id inesperado: %s", vulns[0][0].ID)
	}
}
