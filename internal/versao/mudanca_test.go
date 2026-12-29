package versao

import "testing"

func TestClassificarMudancaSemver(t *testing.T) {
	casos := []struct {
		eco, de, para string
		esperado      string
	}{
		{"npm", "1.2.3", "1.2.4", MudancaPatch},
		{"npm", "1.2.3", "1.3.0", MudancaMinor},
		{"npm", "1.2.3", "2.0.0", MudancaMajor},
		{"npm", "v1.2.3", "1.2.4", MudancaPatch},
		{"npm", "1.2", "1.2.1", MudancaPatch},
		{"nuget", "13.0.1", "13.0.3", MudancaPatch},
		{"nuget", "1.2.3.4", "1.2.3.5", MudancaPatch},
		{"nuget", "1.2.3", "1.3.0", MudancaMinor},
		// Magnitude: descida classifica igual a subida.
		{"npm", "2.0.0", "1.2.3", MudancaMajor},
	}
	for _, c := range casos {
		if got := ClassificarMudanca(c.eco, c.de, c.para); got != c.esperado {
			t.Errorf("ClassificarMudanca(%q, %q, %q) = %q, esperado %q", c.eco, c.de, c.para, got, c.esperado)
		}
	}
}

func TestClassificarMudancaZeroXConservador(t *testing.T) {
	casos := []struct {
		eco, de, para string
		esperado      string
	}{
		// 0.x: mudanca no 2o segmento e tratada como major.
		{"npm", "0.1.2", "0.2.0", MudancaMajor},
		{"npm", "0.9.9", "1.0.0", MudancaMajor},
		{"pypi", "0.9.0", "0.10.0", MudancaMajor},
		// 0.x: mudanca no 3o segmento e tratada como minor.
		{"npm", "0.1.2", "0.1.3", MudancaMinor},
		{"pypi", "0.31.0", "0.31.1", MudancaMinor},
	}
	for _, c := range casos {
		if got := ClassificarMudanca(c.eco, c.de, c.para); got != c.esperado {
			t.Errorf("ClassificarMudanca(%q, %q, %q) = %q, esperado %q", c.eco, c.de, c.para, got, c.esperado)
		}
	}
}

func TestClassificarMudancaPEP440(t *testing.T) {
	casos := []struct {
		eco, de, para string
		esperado      string
	}{
		{"pypi", "2.28.1", "2.31.0", MudancaMinor},
		{"pypi", "2.28.1", "2.28.2", MudancaPatch},
		{"PyPI", "1.9.0", "2.0.0", MudancaMajor},
		{"pip", "1.0", "1.0.1", MudancaPatch},
		{"python", "1.0", "1.1", MudancaMinor},
		// Epoch PEP 440 diferente e major.
		{"pypi", "1!1.0.0", "2!1.0.0", MudancaMajor},
	}
	for _, c := range casos {
		if got := ClassificarMudanca(c.eco, c.de, c.para); got != c.esperado {
			t.Errorf("ClassificarMudanca(%q, %q, %q) = %q, esperado %q", c.eco, c.de, c.para, got, c.esperado)
		}
	}
}

func TestClassificarMudancaDesconhecida(t *testing.T) {
	casos := []struct {
		eco, de, para string
	}{
		{"npm", "", "1.2.4"},
		{"npm", "1.2.3", ""},
		{"npm", "1.2.3", "1.2.3"},        // sem mudanca numerica
		{"npm", "1.2", "1.2.0"},          // igual apos completar com zeros
		{"npm", "1.2.3", "v1.2.3"},       // igual, so prefixo v
		{"npm", "1.2.3-alpha", "1.2.3"},  // so pre-release mudou
		{"npm", "nao-e-versao", "1.0.0"}, // nao parseavel
		{"npm", "1.0.0", "x.y.z"},
		{"pypi", "1.0a1", "1.0"},     // so stage mudou
		{"pypi", "1.0", "1.0.post1"}, // so stage mudou
		{"pypi", "abc", "1.0"},
		{"desconhecido", "1.0.0", "2.0.0"},
		{"", "1.0.0", "2.0.0"},
	}
	for _, c := range casos {
		if got := ClassificarMudanca(c.eco, c.de, c.para); got != MudancaDesconhecida {
			t.Errorf("ClassificarMudanca(%q, %q, %q) = %q, esperado %q", c.eco, c.de, c.para, got, MudancaDesconhecida)
		}
	}
	// Os rotulos literais do contrato.
	if MudancaPatch != "patch" || MudancaMinor != "minor" || MudancaMajor != "major" || MudancaDesconhecida != "desconhecida" {
		t.Errorf("rotulos inesperados: %q %q %q %q", MudancaPatch, MudancaMinor, MudancaMajor, MudancaDesconhecida)
	}
}
