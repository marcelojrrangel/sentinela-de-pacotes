package analise

import (
	"fmt"
	"strings"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/descoberta"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

// Fases reportadas pelo callback de progresso da varredura recursiva.
const (
	FaseDescoberta = "descoberta"
	FaseAnalise    = "analise"
	FaseConcluida  = "concluida"
)

// Progresso descreve o andamento da varredura recursiva.
type Progresso struct {
	Fase       string `json:"fase"`
	Total      int    `json:"total"`
	Analisados int    `json:"analisados"`
	Atual      string `json:"atual,omitempty"`
}

// Totais consolidados da varredura recursiva.
type Totais struct {
	Projetos             int `json:"projetos"`
	ProjetosVerde        int `json:"projetos_verde"`
	ProjetosAmarelo      int `json:"projetos_amarelo"`
	ProjetosVermelho     int `json:"projetos_vermelho"`
	ProjetosInconclusivo int `json:"projetos_inconclusivo"`
	ProjetosErro         int `json:"projetos_erro"`
	Pacotes              int `json:"pacotes"`
	PacotesVulneraveis   int `json:"pacotes_vulneraveis"`
	Vulnerabilidades     int `json:"vulnerabilidades"`
	Reparos              int `json:"reparos"`
}

// ProjetoVarredura e o relatorio de um projeto descoberto, agrupado com seus
// manifestos e totais.
type ProjetoVarredura struct {
	Nome                    string                   `json:"nome"`
	Caminho                 string                   `json:"caminho"`
	Relativo                string                   `json:"relativo"`
	Manifestos              []descoberta.Manifesto   `json:"manifestos"`
	Ecossistemas            []string                 `json:"ecossistemas"`
	Semaforo                relatorio.Semaforo       `json:"semaforo"`
	TotalPacotes            int                      `json:"total_pacotes"`
	TotalPacotesVulneraveis int                      `json:"total_pacotes_vulneraveis"`
	TotalVulnerabilidades   int                      `json:"total_vulnerabilidades"`
	TotalReparos            int                      `json:"total_reparos"`
	Pacotes                 []relatorio.PacoteResumo `json:"pacotes"`
	Avisos                  []string                 `json:"avisos,omitempty"`
	Erro                    string                   `json:"erro,omitempty"`
}

// Varredura e o relatorio agrupado de todos os projetos abaixo de uma raiz.
type Varredura struct {
	Raiz     string             `json:"raiz"`
	Semaforo relatorio.Semaforo `json:"semaforo"`
	Totais   Totais             `json:"totais"`
	Projetos []ProjetoVarredura `json:"projetos"`
	Avisos   []string           `json:"avisos,omitempty"`
}

// AnalisarRaiz descobre recursivamente os projetos abaixo de raiz, analisa
// cada um com o mesmo cliente OSV (aproveitando o cache de detalhes) e
// devolve o resultado agrupado por pasta de projeto.
//
// Falhas em um projeto nao interrompem os demais: o projeto fica com
// Semaforo "erro" e o campo Erro preenchido. O callback progresso pode ser nil.
func AnalisarRaiz(raiz string, client *osv.Cliente, progresso func(Progresso)) (*Varredura, error) {
	emitir := func(p Progresso) {
		if progresso != nil {
			progresso(p)
		}
	}

	desc, err := descoberta.Descobrir(raiz)
	if err != nil {
		return nil, fmt.Errorf("descobrir projetos: %w", err)
	}

	if client == nil {
		client = osv.NewClient()
	}

	total := len(desc.Projetos)
	emitir(Progresso{Fase: FaseDescoberta, Total: total, Analisados: 0})

	resultado := &Varredura{
		Raiz:     desc.Raiz,
		Projetos: make([]ProjetoVarredura, 0, total),
		Avisos:   append([]string(nil), desc.Avisos...),
	}

	for i, p := range desc.Projetos {
		emitir(Progresso{Fase: FaseAnalise, Total: total, Analisados: i, Atual: p.Caminho})

		item := ProjetoVarredura{
			Nome:         p.Nome,
			Caminho:      p.Caminho,
			Relativo:     p.Relativo,
			Manifestos:   p.Manifestos,
			Ecossistemas: p.Ecossistemas,
			Pacotes:      make([]relatorio.PacoteResumo, 0),
		}

		res, err := Analisar(p.Caminho, client)
		if err != nil {
			item.Semaforo = relatorio.Semaforo("erro")
			item.Erro = err.Error()
		} else if res == nil || res.Relatorio == nil {
			item.Semaforo = relatorio.Semaforo("erro")
			item.Erro = "relatorio vazio"
		} else {
			item.Semaforo = res.Semaforo
			item.Pacotes = res.Pacotes
			if item.Pacotes == nil {
				item.Pacotes = make([]relatorio.PacoteResumo, 0)
			}
			item.TotalPacotes = len(res.Pacotes)
			item.TotalVulnerabilidades = res.TotalVulns
			for _, pkg := range res.Pacotes {
				if len(pkg.Vulnerabilidades) > 0 {
					item.TotalPacotesVulneraveis++
					if strings.TrimSpace(pkg.VersaoSeguraSugerida) != "" {
						item.TotalReparos++
					}
				}
			}
			item.Avisos = res.Avisos
		}

		resultado.Projetos = append(resultado.Projetos, item)
		acumularTotais(&resultado.Totais, item)
		emitir(Progresso{Fase: FaseAnalise, Total: total, Analisados: i + 1, Atual: p.Caminho})
	}

	resultado.Semaforo = semaforoAgregado(resultado.Totais, total)
	emitir(Progresso{Fase: FaseConcluida, Total: total, Analisados: total})

	return resultado, nil
}

func acumularTotais(t *Totais, p ProjetoVarredura) {
	t.Projetos++
	switch p.Semaforo {
	case relatorio.Verde:
		t.ProjetosVerde++
	case relatorio.Amarelo:
		t.ProjetosAmarelo++
	case relatorio.Vermelho:
		t.ProjetosVermelho++
	case relatorio.Inconclusivo:
		t.ProjetosInconclusivo++
	default:
		t.ProjetosErro++
	}
	t.Pacotes += p.TotalPacotes
	t.PacotesVulneraveis += p.TotalPacotesVulneraveis
	t.Vulnerabilidades += p.TotalVulnerabilidades
	t.Reparos += p.TotalReparos
}

func semaforoAgregado(t Totais, totalProjetos int) relatorio.Semaforo {
	switch {
	case totalProjetos == 0:
		return relatorio.Inconclusivo
	case t.ProjetosVermelho > 0:
		return relatorio.Vermelho
	case t.ProjetosAmarelo > 0:
		return relatorio.Amarelo
	case t.ProjetosInconclusivo > 0 || t.ProjetosErro > 0:
		return relatorio.Inconclusivo
	default:
		return relatorio.Verde
	}
}
