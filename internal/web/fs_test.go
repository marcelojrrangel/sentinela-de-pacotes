package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type respostaUnidadesTeste struct {
	Unidades []unidadeInfo `json:"unidades"`
}

type respostaListarTeste struct {
	Caminho string      `json:"caminho"`
	Pastas  []pastaInfo `json:"pastas"`
}

func TestFSUnidades(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	rec := requisitar(h, http.MethodGet, "/api/fs/unidades", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200; corpo = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}

	var resp respostaUnidadesTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}
	if len(resp.Unidades) == 0 {
		t.Fatal("esperava ao menos uma unidade")
	}
	for _, u := range resp.Unidades {
		if u.Caminho == "" || u.Nome == "" {
			t.Fatalf("unidade com campos vazios: %+v", u)
		}
	}
	if runtime.GOOS == "windows" {
		achouC := false
		for _, u := range resp.Unidades {
			if filepath.Clean(u.Caminho) == filepath.Clean(`C:\`) {
				achouC = true
				break
			}
		}
		if !achouC {
			t.Fatalf("esperava unidade C:\\ no Windows, obteve: %+v", resp.Unidades)
		}
	} else {
		if filepath.Clean(resp.Unidades[0].Caminho) != "/" {
			t.Fatalf("esperava raiz / em nao-Windows, obteve: %+v", resp.Unidades[0])
		}
	}
}

func TestFSListarNaoRecursivo(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	raiz := t.TempDir()

	// Nivel 1
	if err := os.MkdirAll(filepath.Join(raiz, "zeta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(raiz, "Alpha"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(raiz, "meio"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Nivel 2 (nao deve aparecer)
	if err := os.MkdirAll(filepath.Join(raiz, "Alpha", "filho-profundo"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Arquivo (nao deve aparecer)
	if err := os.WriteFile(filepath.Join(raiz, "arquivo.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := requisitar(h, http.MethodGet, "/api/fs/listar?caminho="+raiz, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200; corpo = %s", rec.Code, rec.Body.String())
	}

	var resp respostaListarTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}
	if filepath.Clean(resp.Caminho) != filepath.Clean(raiz) {
		t.Fatalf("caminho = %q, esperado %q", resp.Caminho, raiz)
	}
	if len(resp.Pastas) != 3 {
		t.Fatalf("esperado 3 pastas, obteve %d: %+v", len(resp.Pastas), resp.Pastas)
	}
	// Ordenado case-insensitive: Alpha, meio, zeta
	if resp.Pastas[0].Nome != "Alpha" || resp.Pastas[1].Nome != "meio" || resp.Pastas[2].Nome != "zeta" {
		t.Fatalf("ordem inesperada: %+v", resp.Pastas)
	}
	for _, p := range resp.Pastas {
		if !filepath.IsAbs(p.Caminho) {
			t.Fatalf("caminho nao absoluto: %+v", p)
		}
		if filepath.Base(p.Caminho) != p.Nome {
			t.Fatalf("nome/caminho inconsistente: %+v", p)
		}
	}
	// Alpha tem filho-profundo, entao temFilhos deve ser true
	if !resp.Pastas[0].TemFilhos {
		t.Fatalf("Alpha deveria ter filhos: %+v", resp.Pastas[0])
	}
	// zeta e meio estao vazios
	if resp.Pastas[1].TemFilhos {
		t.Fatalf("meio nao deveria ter filhos: %+v", resp.Pastas[1])
	}
	if resp.Pastas[2].TemFilhos {
		t.Fatalf("zeta nao deveria ter filhos: %+v", resp.Pastas[2])
	}
}

func TestFSListarFiltroOcultas(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	raiz := t.TempDir()

	for _, nome := range []string{".oculta", "visivel", "$RECYCLE.BIN", "System Volume Information"} {
		if err := os.MkdirAll(filepath.Join(raiz, nome), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// ocultas=0 (padrao) - esconde .oculta e nomes de sistema no Windows
	rec := requisitar(h, http.MethodGet, "/api/fs/listar?caminho="+raiz+"&ocultas=0", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; corpo = %s", rec.Code, rec.Body.String())
	}
	var resp respostaListarTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	nomes := map[string]bool{}
	for _, p := range resp.Pastas {
		nomes[p.Nome] = true
	}
	if !nomes["visivel"] {
		t.Fatalf("visivel deveria aparecer: %+v", resp.Pastas)
	}
	if nomes[".oculta"] {
		t.Fatalf(".oculta nao deveria aparecer com ocultas=0: %+v", resp.Pastas)
	}
	// $RECYCLE.BIN e System Volume Information sao ocultos por regra de sistema
	if nomes["$RECYCLE.BIN"] {
		t.Fatalf("$RECYCLE.BIN nao deveria aparecer com ocultas=0: %+v", resp.Pastas)
	}
	if nomes["System Volume Information"] {
		t.Fatalf("System Volume Information nao deveria aparecer com ocultas=0: %+v", resp.Pastas)
	}

	// ocultas=1 - mostra tudo
	rec2 := requisitar(h, http.MethodGet, "/api/fs/listar?caminho="+raiz+"&ocultas=1", "")
	if rec2.Code != http.StatusOK {
		t.Fatalf("status = %d; corpo = %s", rec2.Code, rec2.Body.String())
	}
	var resp2 respostaListarTeste
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	nomes2 := map[string]bool{}
	for _, p := range resp2.Pastas {
		nomes2[p.Nome] = true
	}
	for _, esperado := range []string{".oculta", "visivel", "$RECYCLE.BIN", "System Volume Information"} {
		if !nomes2[esperado] {
			t.Fatalf("%q deveria aparecer com ocultas=1: %+v", esperado, resp2.Pastas)
		}
	}
}

func TestFSListarBadges(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	raiz := t.TempDir()

	projeto := filepath.Join(raiz, "meu-projeto")
	if err := os.MkdirAll(filepath.Join(projeto, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, nome := range []string{"go.mod", "package.json", "requirements.txt", "app.csproj"} {
		if err := os.WriteFile(filepath.Join(projeto, nome), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Pasta sem badges
	if err := os.MkdirAll(filepath.Join(raiz, "vazia"), 0o755); err != nil {
		t.Fatal(err)
	}

	rec := requisitar(h, http.MethodGet, "/api/fs/listar?caminho="+raiz, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; corpo = %s", rec.Code, rec.Body.String())
	}
	var resp respostaListarTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}

	var achouProjeto, achouVazia bool
	for _, p := range resp.Pastas {
		switch p.Nome {
		case "meu-projeto":
			achouProjeto = true
			esperados := map[string]bool{"git": false, "go": false, "npm": false, "py": false, "dotnet": false}
			for _, b := range p.Badges {
				if _, ok := esperados[b]; ok {
					esperados[b] = true
				}
			}
			for k, v := range esperados {
				if !v {
					t.Fatalf("badge %q ausente em meu-projeto: %+v", k, p.Badges)
				}
			}
		case "vazia":
			achouVazia = true
			if len(p.Badges) != 0 {
				t.Fatalf("vazia nao deveria ter badges: %+v", p.Badges)
			}
		}
	}
	if !achouProjeto || !achouVazia {
		t.Fatalf("pastas esperadas nao encontradas: %+v", resp.Pastas)
	}
}

func TestFSListarErros(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	raiz := t.TempDir()
	arquivo := filepath.Join(raiz, "arquivo.txt")
	if err := os.WriteFile(arquivo, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	casos := []struct {
		nome   string
		url    string
		status int
	}{
		{"caminho vazio", "/api/fs/listar?caminho=", http.StatusBadRequest},
		{"sem parametro", "/api/fs/listar", http.StatusBadRequest},
		{"inexistente", "/api/fs/listar?caminho=" + filepath.Join(raiz, "nao-existe"), http.StatusNotFound},
		{"arquivo nao dir", "/api/fs/listar?caminho=" + arquivo, http.StatusBadRequest},
	}

	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			rec := requisitar(h, http.MethodGet, c.url, "")
			if rec.Code != c.status {
				t.Fatalf("status = %d, esperado %d; corpo = %s", rec.Code, c.status, rec.Body.String())
			}
			var resp respostaErro
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("JSON de erro invalido: %v", err)
			}
			if resp.Erro == "" {
				t.Fatal("mensagem de erro vazia")
			}
		})
	}
}
