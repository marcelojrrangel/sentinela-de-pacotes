package relatorio

import (
	"encoding/json"
	"fmt"
	"os"
)

// Semaforo define o nível de risco do relatório.
type Semaforo string

const (
	Verde   Semaforo = "verde"
	Amarelo Semaforo = "amarelo"
	Vermelho Semaforo = "vermelho"
)

// VulnerabilidadeResumo é o resumo de uma vulnerabilidade para o relatório.
type VulnerabilidadeResumo struct {
	ID      string `json:"id"`
	Sumario string `json:"sumario"`
}

// PacoteResumo é o resumo de um pacote com suas vulnerabilidades.
type PacoteResumo struct {
	Nome         string                   `json:"nome"`
	Versao       string                   `json:"versao"`
	Ecossistema  string                   `json:"ecossistema"`
	Vulnerabilidades []VulnerabilidadeResumo `json:"vulnerabilidades"`
}

// Relatorio é o documento final de análise de cadeia de suprimentos.
type Relatorio struct {
	Projeto   string          `json:"projeto"`
	Semaforo  Semaforo        `json:"semaforo"`
	Pacotes   []PacoteResumo  `json:"pacotes"`
	TotalVulns int            `json:"total_vulnerabilidades"`
}

// Gerar monta o relatorio e classifica o semaforo com base nas vulnerabilidades.
func Gerar(projeto string, pacotes []PacoteResumo) *Relatorio {
	total := 0
	for _, p := range pacotes {
		total += len(p.Vulnerabilidades)
	}

	semaforo := Verde
	switch {
	case total > 10:
		semaforo = Vermelho
	case total > 0:
		semaforo = Amarelo
	}

	return &Relatorio{
		Projeto:      projeto,
		Semaforo:     semaforo,
		Pacotes:      pacotes,
		TotalVulns:   total,
	}
}

// ImprimirTerminal escreve o relatorio no terminal com codificacao de cor do semaforo.
func ImprimirTerminal(r *Relatorio) {
	cor := "\033[32m" // verde
	switch r.Semaforo {
	case Amarelo:
		cor = "\033[33m"
	case Vermelho:
		cor = "\033[31m"
	}
	reset := "\033[0m"

	fmt.Printf("%sVIGIA Supply Chain - Projeto: %s%s\n", cor, r.Projeto, reset)
	fmt.Printf("%sSemaforo: %s%s | Total de vulnerabilidades: %d\n\n", cor, r.Semaforo, reset, r.TotalVulns)

	if len(r.Pacotes) == 0 {
		fmt.Println("Nenhum pacote encontrado.")
		return
	}

	for _, p := range r.Pacotes {
		fmt.Printf("- %s@%s (%s)", p.Nome, p.Versao, p.Ecossistema)
		if len(p.Vulnerabilidades) > 0 {
			fmt.Printf(" -> %d vulnerabilidade(s)", len(p.Vulnerabilidades))
			for _, v := range p.Vulnerabilidades {
				fmt.Printf(" [%s: %s]", v.ID, v.Sumario)
			}
		}
		fmt.Println()
	}
}

// ImprimirJSON escreve o relatorio em JSON no stdout.
func ImprimirJSON(r *Relatorio) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
