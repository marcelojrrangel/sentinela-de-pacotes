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

func TestLerDirectoryPackagesPropsComFixtureCPM(t *testing.T) {
	caminho := filepath.Join("testdata", "cpm", "Directory.Packages.props")
	versoes, err := lerDirectoryPackagesProps(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(versoes) != 3 {
		t.Fatalf("esperado 3 versoes centrais validas, obteve %d: %+v", len(versoes), versoes)
	}
	esperado := map[string]string{
		"newtonsoft.json": "13.0.3",
		"serilog":         "3.1.4",
		"polly":           "8.4.2",
	}
	for nome, versao := range esperado {
		if versoes[nome] != versao {
			t.Errorf("versao central de %q = %q, esperado %q", nome, versoes[nome], versao)
		}
	}
	if _, ok := versoes["versaoporpropriedade"]; ok {
		t.Errorf("versao com propriedade MSBuild nao deveria ser resolvida: %+v", versoes)
	}
}

func TestLerNuGetResolveCPMComFixture(t *testing.T) {
	dir := filepath.Join("testdata", "cpm")
	pacotes, err := lerNuGet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 5 {
		t.Fatalf("esperado 5 pacotes resolvidos, obteve %d: %+v", len(pacotes), pacotes)
	}

	porNome := make(map[string]Pacote, len(pacotes))
	for _, p := range pacotes {
		if p.Origem != "nuget" || p.Tipo != "Direct" {
			t.Errorf("metadados inesperados: %+v", p)
		}
		porNome[p.Nome] = p
	}
	esperado := map[string]string{
		"Newtonsoft.Json":    "13.0.3",
		"serilog":            "3.1.4",
		"Polly":              "8.4.2",
		"ComVersaoExplicita": "1.2.3",
		"ComVersionOverride": "2.0.0",
	}
	for nome, versao := range esperado {
		p, ok := porNome[nome]
		if !ok {
			t.Errorf("pacote %q nao foi resolvido", nome)
			continue
		}
		if p.Versao != versao {
			t.Errorf("pacote %q versao = %q, esperado %q", nome, p.Versao, versao)
		}
	}
	for _, nome := range []string{"VersaoPorPropriedade", "SemVersaoCentral"} {
		if _, ok := porNome[nome]; ok {
			t.Errorf("pacote %q nao deveria ter sido resolvido", nome)
		}
	}
}

func TestLerNuGetCPMUsaDirectoryMaisProximoSubindoArvore(t *testing.T) {
	raiz := t.TempDir()
	if err := os.WriteFile(filepath.Join(raiz, "Directory.Packages.props"), []byte(`<Project><ItemGroup>
  <PackageVersion Include="PacoteRaiz" Version="1.0.0" />
  <PackageVersion Include="PacoteAmbos" Version="1.0.0" />
</ItemGroup></Project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(raiz, "src", "Modulo")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "Directory.Packages.props"), []byte(`<Project><ItemGroup>
  <PackageVersion Include="PacoteAmbos" Version="2.0.0" />
  <PackageVersion Include="PacoteLocal" Version="3.0.0" />
</ItemGroup></Project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	projetoDir := filepath.Join(sub, "Nested", "App")
	if err := os.MkdirAll(projetoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	csproj := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
  <PackageReference Include="PacoteRaiz" />
  <PackageReference Include="PacoteAmbos" />
  <PackageReference Include="PacoteLocal" />
</ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(projetoDir, "App.csproj"), []byte(csproj), 0o644); err != nil {
		t.Fatal(err)
	}

	// Diretorio do projeto sem props: sobe ate src/Modulo e para no props mais proximo.
	// PacoteRaiz nao existe nesse props e deve ser ignorado (nao continua subindo ate a raiz).
	pacotes, err := lerNuGet(raiz)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 2 {
		t.Fatalf("esperado 2 pacotes do props mais proximo, obteve %d: %+v", len(pacotes), pacotes)
	}
	porNome := map[string]Pacote{}
	for _, p := range pacotes {
		porNome[p.Nome] = p
	}
	if porNome["PacoteAmbos"].Versao != "2.0.0" {
		t.Errorf("esperado PacoteAmbos 2.0.0 do props mais proximo, obteve %+v", porNome["PacoteAmbos"])
	}
	if porNome["PacoteLocal"].Versao != "3.0.0" {
		t.Errorf("esperado PacoteLocal 3.0.0, obteve %+v", porNome["PacoteLocal"])
	}
	if _, ok := porNome["PacoteRaiz"]; ok {
		t.Errorf("nao deveria usar o props da raiz quando ha um mais proximo: %+v", pacotes)
	}
}

func TestLerNuGetCPMLeDirectoryNoProprioDiretorio(t *testing.T) {
	dir := t.TempDir()
	props := `<Project><ItemGroup><PackageVersion Include="MeuPacote" Version="4.5.6" /></ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(dir, "Directory.Packages.props"), []byte(props), 0o644); err != nil {
		t.Fatal(err)
	}
	csproj := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="MeuPacote" /></ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(dir, "App.csproj"), []byte(csproj), 0o644); err != nil {
		t.Fatal(err)
	}

	pacotes, err := lerNuGet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pacotes) != 1 || pacotes[0].Nome != "MeuPacote" || pacotes[0].Versao != "4.5.6" {
		t.Fatalf("esperado MeuPacote 4.5.6, obteve %+v", pacotes)
	}
}

func TestLerNuGetCPMDirectoryInvalidoRetornaErro(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Directory.Packages.props"), []byte("<Project><ItemGroup>"), 0o644); err != nil {
		t.Fatal(err)
	}
	csproj := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="X" /></ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(dir, "App.csproj"), []byte(csproj), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := lerNuGet(dir); err == nil {
		t.Fatal("esperado erro para Directory.Packages.props invalido")
	}
}
