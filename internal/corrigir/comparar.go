package corrigir

import "github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"

// Comparativo resume o antes/depois de uma execucao de correcao.
type Comparativo struct {
	Antes                   *relatorio.Relatorio `json:"antes,omitempty"`
	Depois                  *relatorio.Relatorio `json:"depois,omitempty"`
	Resultados              []ResultadoAcao      `json:"resultados,omitempty"`
	DeltaVulns              int                  `json:"delta_vulns"`
	DeltaPacotesVulneraveis int                  `json:"delta_pacotes_vulneraveis"`
	SemaforoAntes           relatorio.Semaforo   `json:"semaforo_antes"`
	SemaforoDepois          relatorio.Semaforo   `json:"semaforo_depois"`
}

// Comparar calcula o comparativo entre o relatorio antes e depois da correcao.
func Comparar(antes, depois *relatorio.Relatorio, resultados []ResultadoAcao) Comparativo {
	c := Comparativo{
		Antes:      antes,
		Depois:     depois,
		Resultados: append([]ResultadoAcao(nil), resultados...),
	}
	if antes != nil {
		c.SemaforoAntes = antes.Semaforo
	}
	if depois != nil {
		c.SemaforoDepois = depois.Semaforo
	}
	c.DeltaVulns = totalVulns(depois) - totalVulns(antes)
	c.DeltaPacotesVulneraveis = pacotesVulneraveis(depois) - pacotesVulneraveis(antes)
	return c
}

func totalVulns(r *relatorio.Relatorio) int {
	if r == nil {
		return 0
	}
	return r.TotalVulns
}

func pacotesVulneraveis(r *relatorio.Relatorio) int {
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
