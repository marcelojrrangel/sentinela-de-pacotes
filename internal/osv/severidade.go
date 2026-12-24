package osv

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	gocvss40 "github.com/pandatix/go-cvss/40"
)

// ClassificacaoSeveridade resume a severidade extraida da OSV.
type ClassificacaoSeveridade struct {
	Pontuacao float64
	Vetor     string
	Rotulo    string
	Nivel     int
	TemCVSS   bool
}

// ClassificarSeveridade escolhe a maior pontuacao CVSS presente em severity.
// Quando nao ha CVSS, tenta usar database_specific.severity como fallback.
func ClassificarSeveridade(detalhe VulnerabilidadeDetalhe) ClassificacaoSeveridade {
	melhor := ClassificacaoSeveridade{Rotulo: "desconhecida"}
	encontrou := false

	for _, sev := range detalhe.Severity {
		pontuacao, vetor, ok := PontuacaoCVSS(sev.Pontuacao)
		if !ok {
			continue
		}
		if !encontrou || pontuacao > melhor.Pontuacao {
			encontrou = true
			rotulo, nivel := rotuloPorPontuacao(pontuacao)
			melhor = ClassificacaoSeveridade{
				Pontuacao: pontuacao,
				Vetor:     vetor,
				Rotulo:    rotulo,
				Nivel:     nivel,
				TemCVSS:   true,
			}
		}
	}
	if encontrou {
		return melhor
	}

	if raw, ok := detalhe.DatabaseSpecific["severity"]; ok {
		var texto string
		if err := json.Unmarshal(raw, &texto); err == nil {
			rotulo, nivel := rotuloExterno(texto)
			if rotulo != "" {
				return ClassificacaoSeveridade{Rotulo: rotulo, Nivel: nivel}
			}
		}
	}
	return melhor
}

func rotuloPorPontuacao(p float64) (string, int) {
	switch {
	case p >= 9.0:
		return "critica", 4
	case p >= 7.0:
		return "alta", 3
	case p >= 4.0:
		return "media", 2
	case p > 0:
		return "baixa", 1
	default:
		return "nenhuma", 0
	}
}

func rotuloExterno(texto string) (string, int) {
	switch strings.ToUpper(strings.TrimSpace(texto)) {
	case "CRITICAL", "CRITICA", "CRÍTICA":
		return "critica", 4
	case "HIGH", "ALTA":
		return "alta", 3
	case "MODERATE", "MEDIUM", "MEDIA", "MÉDIA":
		return "media", 2
	case "LOW", "BAIXA":
		return "baixa", 1
	case "NONE", "NENHUMA":
		return "nenhuma", 0
	default:
		return "", 0
	}
}

// PontuacaoCVSS aceita uma pontuacao numerica ou um vetor CVSS v3.x/v2.0.
func PontuacaoCVSS(score string) (float64, string, bool) {
	s := strings.TrimSpace(score)
	if s == "" {
		return 0, "", false
	}
	if p, err := strconv.ParseFloat(s, 64); err == nil {
		if p < 0 || p > 10 {
			return 0, "", false
		}
		return p, "", true
	}

	upper := strings.ToUpper(s)
	switch {
	case strings.HasPrefix(upper, "CVSS:3.0/"), strings.HasPrefix(upper, "CVSS:3.1/"):
		p, ok := pontuacaoCVSS3(s)
		return p, s, ok
	case strings.HasPrefix(upper, "CVSS:2.0/"):
		p, ok := pontuacaoCVSS2(s)
		return p, s, ok
	case strings.HasPrefix(upper, "CVSS:4.0/"):
		cvss, err := gocvss40.ParseVector(s)
		if err != nil {
			return 0, "", false
		}
		return cvss.Score(), s, true
	default:
		return 0, "", false
	}
}

func pontuacaoCVSS3(vetor string) (float64, bool) {
	partes := strings.Split(strings.ToUpper(strings.TrimSpace(vetor)), "/")
	if len(partes) < 2 {
		return 0, false
	}
	m := make(map[string]string, len(partes)-1)
	for _, parte := range partes[1:] {
		k, v, ok := strings.Cut(parte, ":")
		if !ok || k == "" || v == "" {
			return 0, false
		}
		m[k] = v
	}

	av, ok := valorMetrica(m, "AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if !ok {
		return 0, false
	}
	ac, ok := valorMetrica(m, "AC", map[string]float64{"L": 0.77, "H": 0.44})
	if !ok {
		return 0, false
	}
	ui, ok := valorMetrica(m, "UI", map[string]float64{"N": 0.85, "R": 0.62})
	if !ok {
		return 0, false
	}
	escopo := m["S"]
	if escopo != "U" && escopo != "C" {
		return 0, false
	}
	tabelaPR := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if escopo == "C" {
		tabelaPR = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok := valorMetrica(m, "PR", tabelaPR)
	if !ok {
		return 0, false
	}
	c, ok := valorMetrica(m, "C", map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0})
	if !ok {
		return 0, false
	}
	i, ok := valorMetrica(m, "I", map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0})
	if !ok {
		return 0, false
	}
	a, ok := valorMetrica(m, "A", map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0})
	if !ok {
		return 0, false
	}

	iscBase := 1 - (1-c)*(1-i)*(1-a)
	var impacto float64
	if escopo == "U" {
		impacto = 6.42 * iscBase
	} else {
		impacto = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	explorabilidade := 8.22 * av * ac * pr * ui

	if impacto <= 0 {
		return 0, true
	}
	if escopo == "U" {
		return arredondarParaCimaCVSS(math.Min(impacto+explorabilidade, 10)), true
	}
	return arredondarParaCimaCVSS(math.Min(1.08*(impacto+explorabilidade), 10)), true
}

func arredondarParaCimaCVSS(v float64) float64 {
	if v <= 0 {
		return 0
	}
	if v > 10 {
		v = 10
	}
	inteiro := int(math.Round(v * 100000))
	if inteiro%10000 == 0 {
		return float64(inteiro) / 100000
	}
	return float64(inteiro/10000+1) / 10
}

func pontuacaoCVSS2(vetor string) (float64, bool) {
	partes := strings.Split(strings.ToUpper(strings.TrimSpace(vetor)), "/")
	if len(partes) < 2 {
		return 0, false
	}
	m := make(map[string]string, len(partes)-1)
	for _, parte := range partes[1:] {
		k, v, ok := strings.Cut(parte, ":")
		if !ok || k == "" || v == "" {
			return 0, false
		}
		m[k] = v
	}

	av, ok := valorMetrica(m, "AV", map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0})
	if !ok {
		return 0, false
	}
	ac, ok := valorMetrica(m, "AC", map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71})
	if !ok {
		return 0, false
	}
	au, ok := valorMetrica(m, "AU", map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704})
	if !ok {
		return 0, false
	}
	c, ok := valorMetrica(m, "C", map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660})
	if !ok {
		return 0, false
	}
	i, ok := valorMetrica(m, "I", map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660})
	if !ok {
		return 0, false
	}
	a, ok := valorMetrica(m, "A", map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660})
	if !ok {
		return 0, false
	}

	impacto := 10.41 * (1 - (1-c)*(1-i)*(1-a))
	explorabilidade := 20 * av * ac * au
	fator := 0.0
	if impacto > 0 {
		fator = 1.176
	}
	base := ((0.6 * impacto) + (0.4 * explorabilidade) - 1.5) * fator
	if base < 0 {
		base = 0
	}
	if base > 10 {
		base = 10
	}
	return math.Round(base*10) / 10, true
}

func valorMetrica(m map[string]string, chave string, tabela map[string]float64) (float64, bool) {
	v, ok := m[chave]
	if !ok {
		return 0, false
	}
	valor, ok := tabela[v]
	return valor, ok
}
