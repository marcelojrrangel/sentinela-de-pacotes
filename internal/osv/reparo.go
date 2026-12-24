package osv

import (
	"sort"
	"strings"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/versao"
)

// ExtrairVersaoCorrigida procura em affected.ranges.events o menor evento fixed
// que seja maior que a versao atual e que nao esteja contido em outro range
// afetado do mesmo pacote. Retorna "" quando nao ha correcao publicada.
func ExtrairVersaoCorrigida(detalhe VulnerabilidadeDetalhe, ecossistema, nome, versaoAtual string) string {
	candidatos := make([]string, 0)
	vistos := make(map[string]bool)

	for _, afetado := range detalhe.Affected {
		if !afetadoCorresponde(afetado, ecossistema, nome) {
			continue
		}
		for _, r := range afetado.Ranges {
			if isRangeGit(r) {
				continue
			}
			for _, evento := range r.Eventos {
				fix := strings.TrimSpace(evento.Fixed)
				if fix == "" || vistos[fix] {
					continue
				}
				if versaoAtual != "" && versao.Comparar(ecossistema, fix, versaoAtual) <= 0 {
					continue
				}
				vistos[fix] = true
				candidatos = append(candidatos, fix)
			}
		}
	}

	sort.SliceStable(candidatos, func(i, j int) bool {
		return versao.Comparar(ecossistema, candidatos[i], candidatos[j]) < 0
	})

	for _, candidato := range candidatos {
		if !afetadoNaVersao(detalhe, ecossistema, nome, candidato) {
			return candidato
		}
	}
	return ""
}

func afetadoNaVersao(detalhe VulnerabilidadeDetalhe, ecossistema, nome, v string) bool {
	for _, afetado := range detalhe.Affected {
		if !afetadoCorresponde(afetado, ecossistema, nome) {
			continue
		}
		for _, r := range afetado.Ranges {
			if isRangeGit(r) {
				continue
			}
			if rangeAfeta(r, ecossistema, v) {
				return true
			}
		}
	}
	return false
}

func afetadoCorresponde(afetado Afetado, ecossistema, nome string) bool {
	nomeAfetado := strings.TrimSpace(afetado.Pacote.Nome)
	if nomeAfetado == "" {
		return false
	}
	ecoAfetado := strings.TrimSpace(afetado.Pacote.Ecossistema)
	if ecoAfetado != "" && ecossistema != "" && !strings.EqualFold(ecoAfetado, ecossistema) {
		return false
	}
	eco := ecossistema
	if eco == "" {
		eco = ecoAfetado
	}
	return normalizarNome(eco, nomeAfetado) == normalizarNome(eco, nome)
}

func normalizarNome(ecossistema, nome string) string {
	n := strings.ToLower(strings.TrimSpace(nome))
	if strings.EqualFold(ecossistema, "pypi") || strings.EqualFold(ecossistema, "pip") {
		var b strings.Builder
		ultimoSeparador := false
		for _, r := range n {
			if r == '-' || r == '_' || r == '.' {
				if !ultimoSeparador {
					b.WriteByte('-')
					ultimoSeparador = true
				}
				continue
			}
			ultimoSeparador = false
			b.WriteRune(r)
		}
		return b.String()
	}
	return n
}

func isRangeGit(r RangeAfetado) bool {
	return strings.EqualFold(strings.TrimSpace(r.Tipo), "GIT")
}

func rangeAfeta(r RangeAfetado, ecossistema, v string) bool {
	if len(r.Eventos) == 0 {
		return false
	}
	eventos := append([]EventoRange(nil), r.Eventos...)
	sort.SliceStable(eventos, func(i, j int) bool {
		return versao.Comparar(ecossistema, versaoEvento(eventos[i]), versaoEvento(eventos[j])) < 0
	})

	afetado := false
	for _, evento := range eventos {
		if evento.Introduced != "" {
			if evento.Introduced == "0" || versao.Comparar(ecossistema, v, evento.Introduced) >= 0 {
				afetado = true
			} else if !afetado {
				break
			}
		}
		if evento.Fixed != "" {
			if versao.Comparar(ecossistema, v, evento.Fixed) >= 0 {
				afetado = false
				continue
			}
			break
		}
		if evento.LastAffected != "" {
			if versao.Comparar(ecossistema, v, evento.LastAffected) > 0 {
				afetado = false
				continue
			}
			break
		}
		if evento.Limit != "" {
			if versao.Comparar(ecossistema, v, evento.Limit) >= 0 {
				afetado = false
				continue
			}
			break
		}
	}
	return afetado
}

func versaoEvento(evento EventoRange) string {
	switch {
	case evento.Introduced != "":
		return evento.Introduced
	case evento.Fixed != "":
		return evento.Fixed
	case evento.LastAffected != "":
		return evento.LastAffected
	default:
		return evento.Limit
	}
}
