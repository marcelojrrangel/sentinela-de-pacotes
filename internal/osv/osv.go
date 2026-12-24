package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
)

// Cliente da API de vulnerabilidades OSV (https://api.osv.dev).
type Cliente struct {
	BaseURL string
	HTTP    *http.Client

	mu    sync.Mutex
	cache map[string]VulnerabilidadeDetalhe
}

func NewClient() *Cliente {
	return &Cliente{
		BaseURL: "https://api.osv.dev",
		HTTP:    http.DefaultClient,
		cache:   make(map[string]VulnerabilidadeDetalhe),
	}
}

// consultaBatch representa o corpo da requisicao /v1/querybatch.
type consultaBatch struct {
	Queries []consulta `json:"queries"`
}

type consulta struct {
	Pacote `json:"package"`
	Versao string `json:"version"`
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

// Severidade representa uma entrada do campo severity da OSV.
type Severidade struct {
	Tipo      string `json:"type"`
	Pontuacao string `json:"score"`
}

// EventoRange representa um evento de range OSV (introduced, fixed, etc.).
type EventoRange struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// RangeAfetado representa um range de versoes afetadas na OSV.
type RangeAfetado struct {
	Tipo    string        `json:"type"`
	Eventos []EventoRange `json:"events"`
}

// PacoteAfetado identifica o pacote ao qual um bloco affected se refere.
type PacoteAfetado struct {
	Ecossistema string `json:"ecosystem"`
	Nome        string `json:"name"`
}

// Afetado representa um item de affected no detalhe de uma vulnerabilidade OSV.
type Afetado struct {
	Pacote  PacoteAfetado  `json:"package"`
	Ranges  []RangeAfetado `json:"ranges"`
	Versoes []string       `json:"versions,omitempty"`
}

// VulnerabilidadeDetalhe e o detalhe retornado por GET /v1/vulns/{id}.
type VulnerabilidadeDetalhe struct {
	ID               string                     `json:"id"`
	Summary          string                     `json:"summary"`
	Severity         []Severidade               `json:"severity,omitempty"`
	Affected         []Afetado                  `json:"affected,omitempty"`
	DatabaseSpecific map[string]json.RawMessage `json:"database_specific,omitempty"`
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

	endpoint := c.BaseURL + "/v1/querybatch"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(corpo))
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

// BuscarDetalhes obtem o detalhe completo de cada ID via GET /v1/vulns/{id}.
// Apenas IDs unicos sao consultados e os resultados ficam em cache na memoria do cliente.
func (c *Cliente) BuscarDetalhes(ids []string) (map[string]VulnerabilidadeDetalhe, error) {
	detalhes := make(map[string]VulnerabilidadeDetalhe, len(ids))

	c.mu.Lock()
	if c.cache == nil {
		c.cache = make(map[string]VulnerabilidadeDetalhe)
	}
	faltantes := make([]string, 0, len(ids))
	vistos := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || vistos[id] {
			continue
		}
		vistos[id] = true
		if detalhe, ok := c.cache[id]; ok {
			detalhes[id] = detalhe
			continue
		}
		faltantes = append(faltantes, id)
	}
	c.mu.Unlock()

	if len(faltantes) == 0 {
		return detalhes, nil
	}

	type resultadoDetalhe struct {
		id      string
		detalhe VulnerabilidadeDetalhe
		err     error
	}

	const maxConcorrencia = 8
	sem := make(chan struct{}, maxConcorrencia)
	canal := make(chan resultadoDetalhe, len(faltantes))
	var wg sync.WaitGroup

	for _, id := range faltantes {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			detalhe, err := c.buscarDetalheRemoto(id)
			if err == nil {
				c.mu.Lock()
				c.cache[id] = detalhe
				c.mu.Unlock()
			}
			canal <- resultadoDetalhe{id: id, detalhe: detalhe, err: err}
		}(id)
	}

	go func() {
		wg.Wait()
		close(canal)
	}()

	var primeiroErro error
	for r := range canal {
		if r.err != nil {
			if primeiroErro == nil {
				primeiroErro = r.err
			}
			continue
		}
		detalhes[r.id] = r.detalhe
	}
	return detalhes, primeiroErro
}

// BuscarSumarios mantem a assinatura antiga e obtem apenas os summary dos IDs.
func (c *Cliente) BuscarSumarios(ids []string) (map[string]string, error) {
	detalhes, err := c.BuscarDetalhes(ids)
	sumarios := make(map[string]string, len(detalhes))
	for id, detalhe := range detalhes {
		sumarios[id] = detalhe.Summary
	}
	return sumarios, err
}

func (c *Cliente) buscarDetalheRemoto(id string) (VulnerabilidadeDetalhe, error) {
	endpoint := c.BaseURL + "/v1/vulns/" + url.PathEscape(id)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return VulnerabilidadeDetalhe{}, fmt.Errorf("criar requisicao de %s: %w", id, err)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return VulnerabilidadeDetalhe{}, fmt.Errorf("executar requisicao de %s: %w", id, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		dados, _ := io.ReadAll(resp.Body)
		return VulnerabilidadeDetalhe{}, fmt.Errorf("osv respondeu %d para %s: %s", resp.StatusCode, id, string(dados))
	}

	var detalhe VulnerabilidadeDetalhe
	if err := json.NewDecoder(resp.Body).Decode(&detalhe); err != nil {
		return VulnerabilidadeDetalhe{}, fmt.Errorf("decodificar detalhe de %s: %w", id, err)
	}
	if detalhe.ID == "" {
		detalhe.ID = id
	}
	return detalhe, nil
}

// PacoteOSV representa um pacote para consulta na API OSV.
type PacoteOSV struct {
	Ecossistema string
	Nome        string
	Versao      string
}

// MapearInventario converte o Inventario em uma lista plana de PacoteOSV.
// O terceiro argumento (NuGet) e variadico para manter compatibilidade com
// chamadas antigas de dois ecossistemas.
func MapearInventario(npm []PacoteInventario, python []PacoteInventario, nuget ...[]PacoteInventario) []PacoteOSV {
	total := len(npm) + len(python)
	for _, lista := range nuget {
		total += len(lista)
	}
	out := make([]PacoteOSV, 0, total)
	for _, p := range npm {
		out = append(out, PacoteOSV{Ecossistema: "npm", Nome: p.Nome, Versao: p.Versao})
	}
	for _, p := range python {
		out = append(out, PacoteOSV{Ecossistema: "PyPI", Nome: p.Nome, Versao: p.Versao})
	}
	for _, lista := range nuget {
		for _, p := range lista {
			out = append(out, PacoteOSV{Ecossistema: "NuGet", Nome: p.Nome, Versao: p.Versao})
		}
	}
	return out
}

// PacoteInventario é um alias leve para compatibilidade com o inventario.
type PacoteInventario struct {
	Nome   string
	Versao string
}
