package versao

import "testing"

func TestCompararSemver(t *testing.T) {
	casos := []struct {
		eco, a, b string
		esperado  int
	}{
		{"npm", "4.17.20", "4.17.21", -1},
		{"npm", "v1.2.3", "1.2.3", 0},
		{"npm", "2.0.0-alpha", "2.0.0", -1},
		{"npm", "2.0.0-alpha.1", "2.0.0-alpha.2", -1},
		{"npm", "2.0.0-rc.1", "2.0.0-beta.9", 1},
		{"nuget", "13.0.1", "13.0.3", -1},
		{"nuget", "1.2.3.4", "1.2.3.5", -1},
		{"nuget", "1.2.3", "1.2.3.0", 0},
	}
	for _, c := range casos {
		if got := Comparar(c.eco, c.a, c.b); got != c.esperado {
			t.Errorf("Comparar(%q, %q, %q) = %d, esperado %d", c.eco, c.a, c.b, got, c.esperado)
		}
	}
}

func TestCompararPEP440(t *testing.T) {
	casos := []struct {
		a, b     string
		esperado int
	}{
		{"2.28.1", "2.31.0", -1},
		{"1.0.dev1", "1.0a1", -1},
		{"1.0a1", "1.0", -1},
		{"1.0", "1.0.post1", -1},
		{"1.0rc1", "1.0", -1},
		{"2.0.0", "2.0", 0},
	}
	for _, c := range casos {
		if got := Comparar("PyPI", c.a, c.b); got != c.esperado {
			t.Errorf("Comparar(PyPI, %q, %q) = %d, esperado %d", c.a, c.b, got, c.esperado)
		}
	}
}
