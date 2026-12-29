package inventario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLerRequirements(t *testing.T) {
	dir := t.TempDir()
	caminho := filepath.Join(dir, "requirements.txt")
	conteudo := "# comentario\n\nrequests==2.28.1\nflask==2.1.0\n"
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}

	pacotes, err := lerRequirements(caminho)
	if err != nil {
		t.Fatal(err)
	}

	if len(pacotes) != 2 {
		t.Fatalf("esperado 2 pacotes, obteve %d", len(pacotes))
	}
	if pacotes[0].Nome != "requests" || pacotes[0].Versao != "2.28.1" {
		t.Errorf("pacote 0 inesperado: %+v", pacotes[0])
	}
	if pacotes[1].Nome != "flask" || pacotes[1].Versao != "2.1.0" {
		t.Errorf("pacote 1 inesperado: %+v", pacotes[1])
	}
}

func TestLerPackageLockV2(t *testing.T) {
	dir := t.TempDir()
	caminho := filepath.Join(dir, "package-lock.json")
	conteudo := `{
  "lockfileVersion": 2,
  "packages": {
    "": { "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.21" },
    "node_modules/express": { "version": "4.18.1" }
  }
}`
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}

	pacotes, err := lerPackageLock(caminho)
	if err != nil {
		t.Fatal(err)
	}

	if len(pacotes) != 2 {
		t.Fatalf("esperado 2 pacotes, obteve %d", len(pacotes))
	}
	nomes := map[string]bool{}
	for _, p := range pacotes {
		nomes[p.Nome] = true
	}
	if !nomes["lodash"] || !nomes["express"] {
		t.Errorf("pacotes inesperados: %+v", pacotes)
	}
}

func TestLerNaoChamaListadorVSCode(t *testing.T) {
	chamou := false
	original := listarExtensoesVSCodeFunc
	listarExtensoesVSCodeFunc = func() ([]string, error) {
		chamou = true
		return []string{"editora.extensao"}, nil
	}
	t.Cleanup(func() { listarExtensoesVSCodeFunc = original })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Ler(dir)
	if err != nil {
		t.Fatal(err)
	}
	if chamou {
		t.Error("Ler nao deveria chamar o listador de extensoes do VS Code")
	}
	if len(inv.VSCodeExtensoes) != 0 {
		t.Errorf("Ler nao deveria preencher VSCodeExtensoes, obteve %v", inv.VSCodeExtensoes)
	}
	if len(inv.Python) != 1 || inv.Python[0].Nome != "requests" {
		t.Errorf("pacotes inesperados: %+v", inv.Python)
	}
}

func TestLerComExtensoesVSCodeUsaListadorMockavel(t *testing.T) {
	chamou := false
	original := listarExtensoesVSCodeFunc
	listarExtensoesVSCodeFunc = func() ([]string, error) {
		chamou = true
		return []string{"editora.extensao"}, nil
	}
	t.Cleanup(func() { listarExtensoesVSCodeFunc = original })

	inv, err := LerComExtensoesVSCode(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !chamou {
		t.Error("LerComExtensoesVSCode deveria chamar o listador de extensoes")
	}
	if len(inv.VSCodeExtensoes) != 1 || inv.VSCodeExtensoes[0] != "editora.extensao" {
		t.Errorf("extensoes inesperadas: %v", inv.VSCodeExtensoes)
	}
}

func TestLerComExtensoesVSCodeFalhaNaoBloqueia(t *testing.T) {
	original := listarExtensoesVSCodeFunc
	listarExtensoesVSCodeFunc = func() ([]string, error) {
		return nil, os.ErrClosed
	}
	t.Cleanup(func() { listarExtensoesVSCodeFunc = original })

	inv, err := LerComExtensoesVSCode(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if inv == nil || len(inv.VSCodeExtensoes) != 0 {
		t.Errorf("inventario deveria vir sem extensoes e sem erro: %+v", inv)
	}
}

func TestListarExtensoesVSCodeVazio(t *testing.T) {
	// Sem 'code' no PATH no CI: apenas garante que nao trava e retorna nil/vazio.
	extensoes, err := listarExtensoesVSCode()
	if err != nil {
		t.Logf("code nao disponível (ok): %v", err)
		return
	}
	if extensoes == nil {
		extensoes = []string{}
	}
	for _, e := range extensoes {
		if !strings.Contains(e, ".") && e != "" {
			t.Errorf("extensao invalida: %q", e)
		}
	}
}
