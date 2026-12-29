package corrigir

import (
	"encoding/json"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func TestCompararDeltaVulnsEPacotes(t *testing.T) {
	antes := &relatorio.Relatorio{
		Semaforo:   relatorio.Vermelho,
		TotalVulns: 5,
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "a", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V1"}, {ID: "V2"}, {ID: "V3"}}},
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V4"}, {ID: "V5"}}},
			{Nome: "limpo", Versao: "1.0.0"},
		},
	}
	depois := &relatorio.Relatorio{
		Semaforo:   relatorio.Amarelo,
		TotalVulns: 2,
		Pacotes: []relatorio.PacoteResumo{
			// a resolvido totalmente
			{Nome: "a", Versao: "1.0.1"},
			// b mantido (ainda vulneravel)
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V4"}, {ID: "V5"}}},
			{Nome: "limpo", Versao: "1.0.0"},
		},
	}
	resultados := []ResultadoAcao{{Status: StatusAplicado}}

	c := Comparar(antes, depois, resultados)

	if c.DeltaVulns != -3 {
		t.Fatalf("DeltaVulns=%d, want -3", c.DeltaVulns)
	}
	if c.DeltaPacotesVulneraveis != -1 {
		t.Fatalf("DeltaPacotesVulneraveis=%d, want -1", c.DeltaPacotesVulneraveis)
	}
	if c.SemaforoAntes != relatorio.Vermelho {
		t.Fatalf("SemaforoAntes=%s", c.SemaforoAntes)
	}
	if c.SemaforoDepois != relatorio.Amarelo {
		t.Fatalf("SemaforoDepois=%s", c.SemaforoDepois)
	}
	if len(c.Resultados) != 1 || c.Resultados[0].Status != StatusAplicado {
		t.Fatalf("Resultados=%+v", c.Resultados)
	}
	if c.Antes != antes || c.Depois != depois {
		t.Fatalf("ponteiros antes/depois nao preservados")
	}
}

func TestCompararSemMelhoraMantemDeltaZero(t *testing.T) {
	antes := &relatorio.Relatorio{
		Semaforo:   relatorio.Amarelo,
		TotalVulns: 1,
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V1"}}},
		},
	}
	depois := &relatorio.Relatorio{
		Semaforo:   relatorio.Amarelo,
		TotalVulns: 1,
		Pacotes: []relatorio.PacoteResumo{
			{Nome: "b", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V1"}}},
		},
	}

	c := Comparar(antes, depois, nil)
	if c.DeltaVulns != 0 {
		t.Fatalf("DeltaVulns=%d", c.DeltaVulns)
	}
	if c.DeltaPacotesVulneraveis != 0 {
		t.Fatalf("DeltaPacotesVulneraveis=%d", c.DeltaPacotesVulneraveis)
	}
	if c.SemaforoAntes != relatorio.Amarelo || c.SemaforoDepois != relatorio.Amarelo {
		t.Fatalf("semaforos=%s->%s", c.SemaforoAntes, c.SemaforoDepois)
	}
}

func TestCompararNilSeguro(t *testing.T) {
	c := Comparar(nil, nil, nil)
	if c.DeltaVulns != 0 || c.DeltaPacotesVulneraveis != 0 {
		t.Fatalf("deltas inesperados: %+v", c)
	}
	if c.SemaforoAntes != "" || c.SemaforoDepois != "" {
		t.Fatalf("semaforos deveriam ser vazios: %+v", c)
	}
}

func TestCompararSerializacaoJSON(t *testing.T) {
	antes := &relatorio.Relatorio{Semaforo: relatorio.Vermelho, TotalVulns: 2, Pacotes: []relatorio.PacoteResumo{{Nome: "x", Versao: "1.0.0", Vulnerabilidades: []relatorio.VulnerabilidadeResumo{{ID: "V1"}, {ID: "V2"}}}}}
	depois := &relatorio.Relatorio{Semaforo: relatorio.Verde, TotalVulns: 0, Pacotes: []relatorio.PacoteResumo{{Nome: "x", Versao: "1.0.1"}}}
	resultados := []ResultadoAcao{{Acao: Acao{Nome: "x", De: "1.0.0", Para: "1.0.1"}, Status: StatusAplicado, Mensagem: "ok"}}

	c := Comparar(antes, depois, resultados)
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// Campos obrigatorios presentes
	for _, k := range []string{"antes", "depois", "resultados", "delta_vulns", "delta_pacotes_vulneraveis", "semaforo_antes", "semaforo_depois"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("campo %q ausente no JSON: %s", k, string(b))
		}
	}
	if got["delta_vulns"].(float64) != -2 {
		t.Fatalf("delta_vulns=%v", got["delta_vulns"])
	}
	if got["delta_pacotes_vulneraveis"].(float64) != -1 {
		t.Fatalf("delta_pacotes_vulneraveis=%v", got["delta_pacotes_vulneraveis"])
	}
	if got["semaforo_antes"].(string) != "vermelho" {
		t.Fatalf("semaforo_antes=%v", got["semaforo_antes"])
	}
	if got["semaforo_depois"].(string) != "verde" {
		t.Fatalf("semaforo_depois=%v", got["semaforo_depois"])
	}

	resultadosArr := got["resultados"].([]any)
	if len(resultadosArr) != 1 {
		t.Fatalf("resultados len=%d", len(resultadosArr))
	}
	r0 := resultadosArr[0].(map[string]any)
	if r0["status"].(string) != StatusAplicado {
		t.Fatalf("status resultado=%v", r0["status"])
	}
}
