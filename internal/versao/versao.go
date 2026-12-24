// Package versao compara versoes de pacotes nos ecossistemas suportados.
package versao

import (
	"regexp"
	"strconv"
	"strings"
)

// Comparar compara duas versoes e retorna -1 (a < b), 0 (a == b) ou 1 (a > b).
func Comparar(ecossistema, a, b string) int {
	switch strings.ToLower(strings.TrimSpace(ecossistema)) {
	case "npm", "nuget":
		if c, ok := compararSemver(a, b); ok {
			return c
		}
	case "pypi", "pip", "python":
		if c, ok := compararPEP440(a, b); ok {
			return c
		}
	}
	return compararGenerico(a, b)
}

type semver struct {
	nums []int
	pre  []string
}

func parseSemver(v string) (semver, bool) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var pre []string
	if i := strings.IndexByte(v, '-'); i >= 0 {
		if v[i+1:] == "" {
			return semver{}, false
		}
		pre = strings.Split(v[i+1:], ".")
		v = v[:i]
	}
	if v == "" {
		return semver{}, false
	}
	partes := strings.Split(v, ".")
	nums := make([]int, 0, len(partes))
	for _, p := range partes {
		if p == "" {
			return semver{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, false
		}
		nums = append(nums, n)
	}
	return semver{nums: nums, pre: pre}, true
}

func compararSemver(a, b string) (int, bool) {
	sa, okA := parseSemver(a)
	sb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}

	n := len(sa.nums)
	if len(sb.nums) > n {
		n = len(sb.nums)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(sa.nums) {
			va = sa.nums[i]
		}
		if i < len(sb.nums) {
			vb = sb.nums[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}

	// Uma versao final e maior que qualquer pre-release da mesma versao base.
	if len(sa.pre) == 0 && len(sb.pre) == 0 {
		return 0, true
	}
	if len(sa.pre) == 0 {
		return 1, true
	}
	if len(sb.pre) == 0 {
		return -1, true
	}

	n = len(sa.pre)
	if len(sb.pre) < n {
		n = len(sb.pre)
	}
	for i := 0; i < n; i++ {
		pa, pb := sa.pre[i], sb.pre[i]
		na, errA := strconv.Atoi(pa)
		nb, errB := strconv.Atoi(pb)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1, true
			}
			if na > nb {
				return 1, true
			}
		case errA == nil:
			// Identificadores numericos tem precedencia menor que alfanumericos.
			return -1, true
		case errB == nil:
			return 1, true
		default:
			pa = strings.ToLower(pa)
			pb = strings.ToLower(pb)
			if pa < pb {
				return -1, true
			}
			if pa > pb {
				return 1, true
			}
		}
	}
	if len(sa.pre) < len(sb.pre) {
		return -1, true
	}
	if len(sa.pre) > len(sb.pre) {
		return 1, true
	}
	return 0, true
}

var pep440Re = regexp.MustCompile(`(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|rc|c|preview|pre)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

type pep440 struct {
	epoch   int
	release []int
	// stage: -4 dev-only, -3 alpha, -2 beta, -1 rc, 0 final, 1 post
	stage   int
	stageNo int
	// sub: -1 quando ha dev dentro de pre/post, 0 caso contrario
	sub    int
	devNo  int
	hasDev bool
}

func parsePEP440(v string) (pep440, bool) {
	v = strings.TrimSpace(v)
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return pep440{}, false
	}
	out := pep440{}
	if m[1] != "" {
		out.epoch, _ = strconv.Atoi(m[1])
	}
	for _, p := range strings.Split(m[2], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return pep440{}, false
		}
		out.release = append(out.release, n)
	}

	pre := strings.ToLower(m[3])
	preNo := 0
	if m[4] != "" {
		preNo, _ = strconv.Atoi(m[4])
	}
	hasPost := m[5] != ""
	postNo := 0
	if m[6] != "" {
		postNo, _ = strconv.Atoi(m[6])
	}
	hasDev := m[7] != ""
	devNo := 0
	if m[8] != "" {
		devNo, _ = strconv.Atoi(m[8])
	}

	out.hasDev = hasDev
	out.devNo = devNo
	switch {
	case pre != "":
		switch pre {
		case "alpha", "a":
			out.stage = -3
		case "beta", "b":
			out.stage = -2
		default: // rc, c, pre, preview
			out.stage = -1
		}
		out.stageNo = preNo
		if hasDev {
			// 1.0a1.dev1 antecede 1.0a1.
			out.sub = -1
		}
	case hasPost:
		out.stage = 1
		out.stageNo = postNo
		if hasDev {
			// 1.0.post1.dev1 antecede 1.0.post1.
			out.sub = -1
		}
	case hasDev:
		out.stage = -4
		out.stageNo = devNo
	default:
		out.stage = 0
	}
	return out, true
}

func compararPEP440(a, b string) (int, bool) {
	pa, okA := parsePEP440(a)
	pb, okB := parsePEP440(b)
	if !okA || !okB {
		return 0, false
	}
	if pa.epoch != pb.epoch {
		if pa.epoch < pb.epoch {
			return -1, true
		}
		return 1, true
	}
	n := len(pa.release)
	if len(pb.release) > n {
		n = len(pb.release)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa.release) {
			va = pa.release[i]
		}
		if i < len(pb.release) {
			vb = pb.release[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}
	if pa.stage != pb.stage {
		if pa.stage < pb.stage {
			return -1, true
		}
		return 1, true
	}
	if pa.stageNo != pb.stageNo {
		if pa.stageNo < pb.stageNo {
			return -1, true
		}
		return 1, true
	}
	if pa.sub != pb.sub {
		if pa.sub < pb.sub {
			return -1, true
		}
		return 1, true
	}
	if pa.hasDev && pb.hasDev && pa.devNo != pb.devNo {
		if pa.devNo < pb.devNo {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}

func compararGenerico(a, b string) int {
	ta := tokenizar(a)
	tb := tokenizar(b)
	n := len(ta)
	if len(tb) < n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		na, errA := strconv.Atoi(ta[i])
		nb, errB := strconv.Atoi(tb[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		default:
			if ta[i] < tb[i] {
				return -1
			}
			if ta[i] > tb[i] {
				return 1
			}
		}
	}
	if len(ta) < len(tb) {
		return -1
	}
	if len(ta) > len(tb) {
		return 1
	}
	return 0
}

func tokenizar(v string) []string {
	v = strings.ToLower(strings.TrimSpace(v))
	var tokens []string
	var atual strings.Builder
	digito := false
	tem := false
	for _, r := range v {
		if r == '.' || r == '-' || r == '_' || r == '+' || r == ' ' {
			if tem {
				tokens = append(tokens, atual.String())
				atual.Reset()
				tem = false
			}
			continue
		}
		ehDigito := r >= '0' && r <= '9'
		if tem && ehDigito != digito {
			tokens = append(tokens, atual.String())
			atual.Reset()
		}
		atual.WriteRune(r)
		tem = true
		digito = ehDigito
	}
	if tem {
		tokens = append(tokens, atual.String())
	}
	return tokens
}
