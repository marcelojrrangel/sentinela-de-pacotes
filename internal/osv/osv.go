package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Cliente da API de vulnerabilidades OSV (https://api.osv.dev).
type Cliente struct {
	BaseURL   string
	HTTP      *http.Client
}

func NewClient() *Cliente {
	return &Cliente{
		BaseURL: "https://api.osv.dev/v1",
		HTTP:    http.DefaultClient,
	}
}

// consultaBatch representa o corpo da requisicao /v1/querybatch.
type consultaBatch struct {
	Queries []consulta `json:"queries"`
}

type consulta struct {
	Pacote     `json:"package"`
	Versao     string `json:"version"`
}

type Pacote struct {
	Ecossistema string `json:"ecosystem"`
	Nome        string `json:"name"`
}

// respostaBatch representa o corpo da resposta /v1/querybatch.
type respostaBatch struct {
	Resultados []resultado `json:"results"`
}

type resultado struct {
	Vulnerabilidades []vulnerabilidade `json:"vulns"`
}

type vulnerabilidade struct {
	ID      string `json:"id"`
	Sumario string `json:"summary"`
}

// ConsultarBatch envia uma lote de consultas e retorna vulnerabilidades por pacote.
// Cada entrada do resultado corresponde, na mesma ordem, a um pacote de entrada.
func (c *Cliente) ConsultarBatch(pacotes []PacoteOSV) ([][]vulnerabilidade, error) {
	queries := make([]consulta, 0, len(pacotes))
	for _, p := range pacotes {
		queries = append(queries, consulta{
			Pacote: Pacote{Ecossistema: p.Ecossistema, Nome: p.Nome},
			Versao: p.Versao,
		})
	}

	corpo, err := json.Marshal(consultaBatch{Queries: queries})
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}

	url := c.BaseURL + "/v1/querybatch"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(corpo))
	if err != nil {
		return nil, fmt.Errorf("criar requisicao: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executar requisicao: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		dados, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("osv respondeu %d: %s", resp.StatusCode, string(dados))
	}

	var saida respostaBatch
	if err := json.NewDecoder(resp.Body).Decode(&saida); err != nil {
		return nil, fmt.Errorf("decodir resposta: %w", err)
	}

	vulns := make([][]vulnerabilidade, 0, len(saida.Resultados))
	for _, r := range saida.Resultados {
		vulns = append(vulns, r.Vulnerabilidades)
	}
	return vulns, nil
}

// PacoteOSV representa um pacote para consulta na API OSV.
type PacoteOSV struct {
	Ecossistema string
	Nome        string
	Versao      string
}

// MapearInventario converte o Inventario em uma lista plana de PacoteOSV.
func MapearInventario(npm []PacoteInventario, python []PacoteInventario) []PacoteOSV {
	out := make([]PacoteOSV, 0, len(npm)+len(python))
	for _, p := range npm {
		out = append(out, PacoteOSV{Ecossistema: "npm", Nome: p.Nome, Versao: p.Versao})
	}
	for _, p := range python {
		out = append(out, PacoteOSV{Ecossistema: "PyPI", Nome: p.Nome, Versao: p.Versao})
	}
	return out
}

// PacoteInventario é um alias leve para compatibilidade com o inventario.
type PacoteInventario struct {
	Nome    string
	Versao  string
}
