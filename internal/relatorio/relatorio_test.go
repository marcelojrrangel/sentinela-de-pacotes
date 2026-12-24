package relatorio

import (
	"testing"
)

func TestGerarSemaforoVerde(t *testing.T) {
	r := Gerar("meu-projeto", nil)
	if r.Semaforo != Verde {
		t.Errorf("esperado verde, obteve %s", r.Semaforo)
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
