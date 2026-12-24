package inventario

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLerPackagesLockNuGetComFixture(t *testing.T) {
	caminho := filepath.Join("testdata", "nuget", "packages.lock.json")
	pacotes, err := lerPackagesLock(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 4 {
		t.Fatalf("esperado 4 pacotes (2 frameworks x 2 deps), obteve %d: %+v", len(pacotes), pacotes)
	}

	porChave := map[string]Pacote{}
	for _, p := range pacotes {
		if p.Origem != "nuget" {
			t.Errorf("origem inesperada: %+v", p)
		}
		porChave[p.Framework+"|"+p.Nome] = p
	}

	net8 := porChave["net8.0|Newtonsoft.Json"]
	if net8.Versao != "13.0.1" || net8.Tipo != "Direct" || net8.Resolvido != "13.0.1" {
		t.Errorf("net8 Newtonsoft.Json inesperado: %+v", net8)
	}
	net9 := porChave["net9.0|Newtonsoft.Json"]
	if net9.Versao != "13.0.3" || net9.Tipo != "Direct" || net9.Resolvido != "13.0.3" {
		t.Errorf("net9 Newtonsoft.Json inesperado: %+v", net9)
	}
	transitiva := porChave["net8.0|System.Text.Json"]
	if transitiva.Versao != "8.0.4" || transitiva.Tipo != "Transitive" || transitiva.Resolvido != "8.0.4" {
		t.Errorf("transitiva inesperada: %+v", transitiva)
	}
}

func TestLerCSProjComFixture(t *testing.T) {
	caminho := filepath.Join("testdata", "nuget", "Sample.csproj")
	pacotes, err := lerCSProj(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 2 {
		t.Fatalf("esperado 2 PackageReference validos, obteve %d: %+v", len(pacotes), pacotes)
	}

	if pacotes[0].Nome != "Newtonsoft.Json" || pacotes[0].Versao != "13.0.1" {
		t.Errorf("pacote 0 inesperado: %+v", pacotes[0])
	}
	if pacotes[1].Nome != "Serilog" || pacotes[1].Versao != "3.1.1" {
		t.Errorf("pacote 1 inesperado: %+v", pacotes[1])
	}
	for _, p := range pacotes {
		if p.Origem != "nuget" || p.Tipo != "Direct" {
			t.Errorf("metadados inesperados: %+v", p)
		}
	}
}

func TestLerNuGetPrefereLockAoCsproj(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.ReadFile(filepath.Join("testdata", "nuget", "packages.lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	csproj, err := os.ReadFile(filepath.Join("testdata", "nuget", "Sample.csproj"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "packages.lock.json"), lock, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Sample.csproj"), csproj, 0o644); err != nil {
		t.Fatal(err)
	}

	pacotes, err := lerNuGet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 4 {
		t.Fatalf("esperado 4 pacotes do lock (csproj ignorado), obteve %d: %+v", len(pacotes), pacotes)
	}
	for _, p := range pacotes {
		if p.Nome == "Serilog" {
			t.Errorf("csproj nao deveria ter sido lido quando ha lock: %+v", p)
		}
	}
}

func TestLerNuGetUsaCsprojSemLock(t *testing.T) {
	dir := t.TempDir()
	csproj, err := os.ReadFile(filepath.Join("testdata", "nuget", "Sample.csproj"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "App.csproj"), csproj, 0o644); err != nil {
		t.Fatal(err)
	}
	// Arquivos em bin/obj devem ser ignorados.
	if err := os.MkdirAll(filepath.Join(dir, "bin", "Debug"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "Debug", "Ignorado.csproj"), csproj, 0o644); err != nil {
		t.Fatal(err)
	}

	pacotes, err := lerNuGet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 2 {
		t.Fatalf("esperado 2 pacotes do csproj, obteve %d: %+v", len(pacotes), pacotes)
	}
	if pacotes[0].Nome != "Newtonsoft.Json" || pacotes[1].Nome != "Serilog" {
		t.Errorf("pacotes inesperados: %+v", pacotes)
	}
}

func TestLerPackagesLockInvalido(t *testing.T) {
	dir := t.TempDir()
	caminho := filepath.Join(dir, "packages.lock.json")
	if err := os.WriteFile(caminho, []byte("{invalido"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := lerPackagesLock(caminho); err == nil {
		t.Fatal("esperado erro para JSON invalido")
	}
}
