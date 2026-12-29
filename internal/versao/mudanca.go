package versao

import "strings"

const (
	MudancaPatch        = "patch"
	MudancaMinor        = "minor"
	MudancaMajor        = "major"
	MudancaDesconhecida = "desconhecida"
)

// ClassificarMudanca classifica a mudanca numerica de `de` para `para`
// no ecossistema informado como "patch", "minor", "major" ou
// "desconhecida", reusando parseSemver (npm/nuget) e parsePEP440
// (pypi/pip/python).
//
// Regras (conservadoras):
//   - versao vazia, nao parseavel no ecossistema ou ecossistema
//     desconhecido: "desconhecida";
//   - segmentos numericos iguais (inclusive so pre-release/stage
//     diferente, ex.: 1.2.3-alpha -> 1.2.3): "desconhecida", pois a
//     mudanca nao e puramente numerica;
//   - 1o segmento diferente: "major"; 2o: "minor"; 3o em diante: "patch";
//   - 0.x (1o segmento de `de` igual a 0, epoch 0 no PEP 440): trata um
//     nivel acima — mudanca no 2o segmento vira "major" e no 3o em
//     diante vira "minor", porque em 0.x nao ha estavel garantido;
//   - epoch PEP 440 diferente: "major".
//
// A classificacao e de magnitude: vale para subida ou descida.
func ClassificarMudanca(ecossistema, de, para string) string {
	switch strings.ToLower(strings.TrimSpace(ecossistema)) {
	case "npm", "nuget":
		a, okA := parseSemver(de)
		b, okB := parseSemver(para)
		if !okA || !okB {
			return MudancaDesconhecida
		}
		return classificarSegmentos(a.nums, b.nums)
	case "pypi", "pip", "python":
		a, okA := parsePEP440(de)
		b, okB := parsePEP440(para)
		if !okA || !okB {
			return MudancaDesconhecida
		}
		if a.epoch != b.epoch {
			return MudancaMajor
		}
		return classificarSegmentos(a.release, b.release)
	default:
		return MudancaDesconhecida
	}
}

// classificarSegmentos compara os segmentos numericos ja parseados,
// completando o mais curto com zeros, e classifica pelo primeiro
// segmento diferente (com o ajuste conservador para 0.x).
func classificarSegmentos(de, para []int) string {
	n := len(de)
	if len(para) > n {
		n = len(para)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(de) {
			va = de[i]
		}
		if i < len(para) {
			vb = para[i]
		}
		if va == vb {
			continue
		}
		if len(de) > 0 && de[0] == 0 {
			if i <= 1 {
				return MudancaMajor
			}
			return MudancaMinor
		}
		switch i {
		case 0:
			return MudancaMajor
		case 1:
			return MudancaMinor
		default:
			return MudancaPatch
		}
	}
	return MudancaDesconhecida
}
