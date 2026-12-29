package relatorio

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/versao"
)

// Semaforo define o nível de risco do relatório.
type Semaforo string

const (
	Verde        Semaforo = "verde"
	Amarelo      Semaforo = "amarelo"
	Vermelho     Semaforo = "vermelho"
	Inconclusivo Semaforo = "inconclusivo"
)

// VulnerabilidadeResumo é o resumo de uma vulnerabilidade para o relatório.
type VulnerabilidadeResumo struct {
	ID                   string  `json:"id"`
	Sumario              string  `json:"sumario"`
	Severidade           string  `json:"severidade,omitempty"`
	PontuacaoCVSS        float64 `json:"pontuacao_cvss,omitempty"`
	VetorCVSS            string  `json:"vetor_cvss,omitempty"`
	VersaoCorrigida      string  `json:"versao_corrigida,omitempty"`
	ComandoAtualizacao   string  `json:"comando_atualizacao,omitempty"`
	SemCorrecaoPublicada bool    `json:"sem_correcao_publicada,omitempty"`
	Mitigacao            string  `json:"mitigacao,omitempty"`
}

// PacoteResumo é o resumo de um pacote com suas vulnerabilidades e sugestão de reparo.
type PacoteResumo struct {
	Nome                 string                  `json:"nome"`
	Versao               string                  `json:"versao"`
	Ecossistema          string                  `json:"ecossistema"`
	Vulnerabilidades     []VulnerabilidadeResumo `json:"vulnerabilidades"`
	VersaoSeguraSugerida string                  `json:"versao_segura_sugerida,omitempty"`
	ComandoAtualizacao   string                  `json:"comando_atualizacao,omitempty"`
	SemCorrecaoPublicada bool                    `json:"sem_correcao_publicada,omitempty"`
	Mitigacao            string                  `json:"mitigacao,omitempty"`
	SeveridadeMaxima     string                  `json:"severidade_maxima,omitempty"`
	PontuacaoMaximaCVSS  float64                 `json:"pontuacao_maxima_cvss,omitempty"`
}

// Relatorio é o documento final de análise de cadeia de suprimentos.
type Relatorio struct {
	Projeto    string         `json:"projeto"`
	Semaforo   Semaforo       `json:"semaforo"`
	Pacotes    []PacoteResumo `json:"pacotes"`
	TotalVulns int            `json:"total_vulnerabilidades"`
}

// ComandoAtualizacao retorna o comando de atualizacao do ecossistema informado.
func ComandoAtualizacao(ecossistema, pacote, versao string) string {
	pacote = strings.TrimSpace(pacote)
	versao = strings.TrimSpace(versao)
	if pacote == "" || versao == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(ecossistema)) {
	case "npm":
		return fmt.Sprintf("npm install %s@%s", pacote, versao)
	case "pypi", "pip", "python":
		return fmt.Sprintf("pip install %s==%s", pacote, versao)
	case "nuget", "dotnet":
		return fmt.Sprintf("dotnet add package %s --version %s", pacote, versao)
	default:
		return ""
	}
}

// binarioNPM resolve o executavel do npm para o SO informado: no Windows
// o shim executavel e npm.cmd (npm.ps1 so roda em shell PowerShell e nao
// pode ser lancado diretamente por exec.Command); fora dele, npm.
func binarioNPM(goos string) string {
	if goos == "windows" {
		return "npm.cmd"
	}
	return "npm"
}

// ComandoTipado e a forma executavel (sem shell) do comando exibido por
// ComandoAtualizacao: retorna binario e argumentos para exec.Command,
// espelhando os mesmos pacotes/versoes da string de exibicao, que segue
// intacta para relatorios. ok=false quando nao ha comando para o
// ecossistema/pacote/versao informados.
func ComandoTipado(ecossistema, pacote, versao string) (bin string, args []string, ok bool) {
	pacote = strings.TrimSpace(pacote)
	versao = strings.TrimSpace(versao)
	if pacote == "" || versao == "" {
		return "", nil, false
	}
	switch strings.ToLower(strings.TrimSpace(ecossistema)) {
	case "npm":
		return binarioNPM(runtime.GOOS), []string{"install", pacote + "@" + versao}, true
	case "pypi", "pip", "python":
		return "pip", []string{"install", pacote + "==" + versao}, true
	case "nuget", "dotnet":
		return "dotnet", []string{"add", "package", pacote, "--version", versao}, true
	default:
		return "", nil, false
	}
}

// MitigacaoGenerica retorna a orientacao usada quando nao ha versao corrigida.
func MitigacaoGenerica() string {
	return "Sem correcao publicada. Mitigacao generica: restrinja o uso do pacote, valide e sanitize entradas, monitore avisos da OSV e avalie remover ou substituir a dependencia."
}

// Gerar monta o relatorio, consolida os reparos e classifica o semaforo.
func Gerar(projeto string, pacotes []PacoteResumo) *Relatorio {
	saida := make([]PacoteResumo, len(pacotes))
	total := 0

	for i, original := range pacotes {
		p := original
		p.Vulnerabilidades = append([]VulnerabilidadeResumo(nil), original.Vulnerabilidades...)
		total += len(p.Vulnerabilidades)

		for j := range p.Vulnerabilidades {
			v := &p.Vulnerabilidades[j]
			if strings.TrimSpace(v.VersaoCorrigida) != "" {
				v.SemCorrecaoPublicada = false
				v.Mitigacao = ""
				if v.ComandoAtualizacao == "" {
					v.ComandoAtualizacao = ComandoAtualizacao(p.Ecossistema, p.Nome, v.VersaoCorrigida)
				}
			} else {
				v.SemCorrecaoPublicada = true
				v.ComandoAtualizacao = ""
				if v.Mitigacao == "" {
					v.Mitigacao = MitigacaoGenerica()
				}
			}
		}

		sort.SliceStable(p.Vulnerabilidades, func(a, b int) bool {
			na := nivelVulnerabilidade(p.Vulnerabilidades[a])
			nb := nivelVulnerabilidade(p.Vulnerabilidades[b])
			if na != nb {
				return na > nb
			}
			sa := p.Vulnerabilidades[a].PontuacaoCVSS
			sb := p.Vulnerabilidades[b].PontuacaoCVSS
			if sa != sb {
				return sa > sb
			}
			return strings.ToLower(p.Vulnerabilidades[a].ID) < strings.ToLower(p.Vulnerabilidades[b].ID)
		})

		if len(p.Vulnerabilidades) > 0 {
			consolidarReparoPacote(&p)
		}
		saida[i] = p
	}

	sort.SliceStable(saida, func(i, j int) bool {
		ni := nivelPacote(saida[i])
		nj := nivelPacote(saida[j])
		if ni != nj {
			return ni > nj
		}
		if saida[i].PontuacaoMaximaCVSS != saida[j].PontuacaoMaximaCVSS {
			return saida[i].PontuacaoMaximaCVSS > saida[j].PontuacaoMaximaCVSS
		}
		if !strings.EqualFold(saida[i].Nome, saida[j].Nome) {
			return strings.ToLower(saida[i].Nome) < strings.ToLower(saida[j].Nome)
		}
		return saida[i].Versao < saida[j].Versao
	})

	semaforo := Verde
	switch {
	case len(saida) == 0:
		semaforo = Inconclusivo
	case total > 10:
		semaforo = Vermelho
	case total > 0:
		semaforo = Amarelo
	}

	return &Relatorio{
		Projeto:    projeto,
		Semaforo:   semaforo,
		Pacotes:    saida,
		TotalVulns: total,
	}
}

func consolidarReparoPacote(p *PacoteResumo) {
	todasCorrigidas := true
	maiorCorrecao := ""
	for _, v := range p.Vulnerabilidades {
		if strings.TrimSpace(v.VersaoCorrigida) == "" {
			todasCorrigidas = false
			continue
		}
		if maiorCorrecao == "" || versao.Comparar(p.Ecossistema, v.VersaoCorrigida, maiorCorrecao) > 0 {
			maiorCorrecao = v.VersaoCorrigida
		}
	}

	if todasCorrigidas && maiorCorrecao != "" {
		p.VersaoSeguraSugerida = maiorCorrecao
		p.SemCorrecaoPublicada = false
		p.Mitigacao = ""
		p.ComandoAtualizacao = ComandoAtualizacao(p.Ecossistema, p.Nome, maiorCorrecao)
	} else {
		p.VersaoSeguraSugerida = ""
		p.ComandoAtualizacao = ""
		p.SemCorrecaoPublicada = true
		p.Mitigacao = MitigacaoGenerica()
	}

	maiorNivel := -1
	maiorPontuacao := 0.0
	rotulo := ""
	for _, v := range p.Vulnerabilidades {
		n := nivelVulnerabilidade(v)
		if n > maiorNivel || (n == maiorNivel && v.PontuacaoCVSS > maiorPontuacao) {
			maiorNivel = n
			maiorPontuacao = v.PontuacaoCVSS
			rotulo = v.Severidade
		}
	}
	if rotulo == "" {
		rotulo = "desconhecida"
	}
	p.SeveridadeMaxima = rotulo
	p.PontuacaoMaximaCVSS = maiorPontuacao
}

func nivelVulnerabilidade(v VulnerabilidadeResumo) int {
	if v.PontuacaoCVSS > 0 {
		switch {
		case v.PontuacaoCVSS >= 9.0:
			return 4
		case v.PontuacaoCVSS >= 7.0:
			return 3
		case v.PontuacaoCVSS >= 4.0:
			return 2
		default:
			return 1
		}
	}
	return nivelPorRotulo(v.Severidade)
}

func nivelPorRotulo(rotulo string) int {
	switch strings.ToLower(strings.TrimSpace(rotulo)) {
	case "critica", "critical":
		return 4
	case "alta", "high":
		return 3
	case "media", "medium", "moderate":
		return 2
	case "baixa", "low":
		return 1
	default:
		return 0
	}
}

func nivelPacote(p PacoteResumo) int {
	if len(p.Vulnerabilidades) == 0 {
		return -1
	}
	nivel := 0
	for _, v := range p.Vulnerabilidades {
		if n := nivelVulnerabilidade(v); n > nivel {
			nivel = n
		}
	}
	return nivel
}

// TopReparos retorna os primeiros pacotes vulneraveis, ja ordenados por severidade.
func (r *Relatorio) TopReparos(limite int) []PacoteResumo {
	if r == nil || limite <= 0 {
		return nil
	}
	out := make([]PacoteResumo, 0, limite)
	for _, p := range r.Pacotes {
		if len(p.Vulnerabilidades) == 0 {
			continue
		}
		out = append(out, p)
		if len(out) == limite {
			break
		}
	}
	return out
}

// ImprimirTerminal escreve o relatorio no terminal com codificacao de cor do semaforo.
func ImprimirTerminal(r *Relatorio) {
	cor := "\033[32m" // verde
	switch r.Semaforo {
	case Amarelo:
		cor = "\033[33m"
	case Vermelho:
		cor = "\033[31m"
	case Inconclusivo:
		cor = "\033[36m"
	}
	reset := "\033[0m"

	fmt.Printf("%sSentinela de Pacotes - Projeto: %s%s\n", cor, r.Projeto, reset)
	fmt.Printf("%sSemaforo: %s%s | Total de vulnerabilidades: %d\n", cor, r.Semaforo, reset, r.TotalVulns)

	vulneraveis := 0
	for _, p := range r.Pacotes {
		if len(p.Vulnerabilidades) > 0 {
			vulneraveis++
		}
	}
	fmt.Printf("Pacotes analisados: %d | Pacotes vulneraveis: %d\n\n", len(r.Pacotes), vulneraveis)

	if len(r.Pacotes) == 0 {
		fmt.Println("Relatorio inconclusivo: nenhum pacote de dependencia foi analisado.")
		return
	}

	if vulneraveis == 0 {
		fmt.Println("Nenhum reparo necessario.")
		return
	}

	reparos := r.TopReparos(10)
	fmt.Printf("Top %d reparos (ordenados por severidade):\n\n", len(reparos))
	for i, p := range reparos {
		severidade := p.SeveridadeMaxima
		if severidade == "" {
			severidade = "desconhecida"
		}
		if p.PontuacaoMaximaCVSS > 0 {
			fmt.Printf("%d. [%s | CVSS %.1f] %s@%s (%s)\n", i+1, severidade, p.PontuacaoMaximaCVSS, p.Nome, p.Versao, p.Ecossistema)
		} else {
			fmt.Printf("%d. [%s] %s@%s (%s)\n", i+1, severidade, p.Nome, p.Versao, p.Ecossistema)
		}
		fmt.Printf("   Versao atual: %s\n", p.Versao)
		if p.VersaoSeguraSugerida != "" {
			fmt.Printf("   Versao segura sugerida: %s\n", p.VersaoSeguraSugerida)
			if p.ComandoAtualizacao != "" {
				fmt.Printf("   Comando de atualizacao: %s\n", p.ComandoAtualizacao)
			}
		} else {
			mitigacao := p.Mitigacao
			if mitigacao == "" {
				mitigacao = MitigacaoGenerica()
			}
			fmt.Printf("   %s\n", mitigacao)
		}

		fmt.Println("   Vulnerabilidades:")
		limite := len(p.Vulnerabilidades)
		const maxDetalhes = 5
		if limite > maxDetalhes {
			limite = maxDetalhes
		}
		for _, v := range p.Vulnerabilidades[:limite] {
			severe := v.Severidade
			if severe == "" {
				severe = "desconhecida"
			}
			if v.PontuacaoCVSS > 0 {
				fmt.Printf("   - %s [%s, CVSS %.1f]: %s\n", v.ID, severe, v.PontuacaoCVSS, v.Sumario)
			} else {
				fmt.Printf("   - %s [%s]: %s\n", v.ID, severe, v.Sumario)
			}
			if v.VersaoCorrigida != "" {
				if v.ComandoAtualizacao != "" {
					fmt.Printf("     Versao corrigida: %s | Comando: %s\n", v.VersaoCorrigida, v.ComandoAtualizacao)
				} else {
					fmt.Printf("     Versao corrigida: %s\n", v.VersaoCorrigida)
				}
			} else {
				mitigacao := v.Mitigacao
				if mitigacao == "" {
					mitigacao = MitigacaoGenerica()
				}
				fmt.Printf("     %s\n", mitigacao)
			}
		}
		if len(p.Vulnerabilidades) > limite {
			fmt.Printf("   ... e mais %d vulnerabilidade(s) (use -json para o detalhe completo).\n", len(p.Vulnerabilidades)-limite)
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
