package descoberta

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func escreverArquivo(t *testing.T, raiz, rel, conteudo string) {
	t.Helper()
	caminho := filepath.Join(raiz, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(caminho), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mapaProjetos(r *Resultado) map[string]Projeto {
	m := make(map[string]Projeto, len(r.Projetos))
	for _, p := range r.Projetos {
		m[p.Relativo] = p
	}
	return m
}

func tiposDe(p Projeto) []string {
	tipos := make([]string, 0, len(p.Manifestos))
	for _, m := range p.Manifestos {
		tipos = append(tipos, m.Tipo)
	}
	return tipos
}

func contemTodos(lista []string, esperados ...string) bool {
	set := make(map[string]bool, len(lista))
	for _, v := range lista {
		set[v] = true
	}
	for _, e := range esperados {
		if !set[e] {
			return false
		}
	}
	return true
}

func TestDescobrirAgrupaPorPastaERespeitaIgnorados(t *testing.T) {
	raiz := t.TempDir()

	// Projetos validos.
	escreverArquivo(t, raiz, "app-node/package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	escreverArquivo(t, raiz, "api-py/requirements.txt", "requests==2.31.0\n")
	escreverArquivo(t, raiz, "lib-dotnet/packages.lock.json", `{"version":1,"dependencies":{}}`)
	escreverArquivo(t, raiz, "legacy/Legacy.csproj", `<Project></Project>`)
	// Solucao .NET com CPM na raiz: os csproj aninhados sao agrupados na pasta do CPM.
	escreverArquivo(t, raiz, "solution/Directory.Packages.props", `<Project></Project>`)
	escreverArquivo(t, raiz, "solution/src/App/App.csproj", `<Project></Project>`)
	escreverArquivo(t, raiz, "solution/src/Api/Api.csproj", `<Project></Project>`)

	// Diretorios ignorados em qualquer nivel.
	ignorados := []string{
		".git/package-lock.json",
		"node_modules/pacote/package-lock.json",
		"bin/requirements.txt",
		"obj/packages.lock.json",
		".vs/Qualquer.csproj",
		"venv/requirements.txt",
		".venv/requirements.txt",
		"Library/PackageCache/package-lock.json",
		"testdata/sub/package-lock.json",
		"app-node/node_modules/dep/package-lock.json",
		"solution/src/App/bin/Debug/ignorado.csproj",
		"solution/src/App/obj/Debug/ignorado.csproj",
		"api-py/.venv/lib/requirements.txt",
		"lib-dotnet/testdata/packages.lock.json",
	}
	for _, rel := range ignorados {
		escreverArquivo(t, raiz, rel, "conteudo")
	}

	res, err := Descobrir(raiz)
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(raiz)
	if res.Raiz != abs {
		t.Errorf("raiz = %q, esperado %q", res.Raiz, abs)
	}

	esperados := []string{"api-py", "app-node", "legacy", "lib-dotnet", "solution"}
	if len(res.Projetos) != len(esperados) {
		t.Fatalf("esperado %d projetos, obteve %d: %+v", len(esperados), len(res.Projetos), res.Projetos)
	}
	for i, rel := range esperados {
		if res.Projetos[i].Relativo != rel {
			t.Errorf("projeto[%d] relativo = %q, esperado %q", i, res.Projetos[i].Relativo, rel)
		}
	}

	porRel := mapaProjetos(res)
	if p := porRel["app-node"]; p.Nome != "app-node" || !contemTodos(p.Ecossistemas, "npm") || len(p.Manifestos) != 1 {
		t.Errorf("projeto app-node inesperado: %+v", p)
	}
	if p := porRel["api-py"]; !contemTodos(p.Ecossistemas, "pypi") || len(p.Manifestos) != 1 {
		t.Errorf("projeto api-py inesperado: %+v", p)
	}
	if p := porRel["lib-dotnet"]; !contemTodos(p.Ecossistemas, "nuget") || p.Manifestos[0].Tipo != TipoNuGetLock {
		t.Errorf("projeto lib-dotnet inesperado: %+v", p)
	}
	if p := porRel["legacy"]; !contemTodos(p.Ecossistemas, "nuget") || p.Manifestos[0].Tipo != TipoCSProj {
		t.Errorf("projeto legacy inesperado: %+v", p)
	}

	// A pasta do CPM agrupa o proprio CPM e os csproj aninhados.
	sol := porRel["solution"]
	if !contemTodos(sol.Ecossistemas, "nuget") {
		t.Errorf("solution ecossistemas = %v", sol.Ecossistemas)
	}
	if len(sol.Manifestos) != 3 {
		t.Fatalf("solution deveria ter 3 manifestos (cpm + 2 csproj), obteve %+v", sol.Manifestos)
	}
	tipos := tiposDe(sol)
	if !contemTodos(tipos, TipoCPM, TipoCSProj, TipoCSProj) {
		t.Errorf("tipos de manifesto da solution = %v", tipos)
	}
	caminhos := map[string]bool{}
	for _, m := range sol.Manifestos {
		caminhos[m.Caminho] = true
	}
	for _, esperado := range []string{
		"solution/Directory.Packages.props",
		"solution/src/App/App.csproj",
		"solution/src/Api/Api.csproj",
	} {
		if !caminhos[esperado] {
			t.Errorf("manifesto %q ausente na solution: %+v", esperado, sol.Manifestos)
		}
	}

	for rel, p := range porRel {
		for _, m := range p.Manifestos {
			for _, proibido := range []string{"/node_modules/", "/bin/", "/obj/", "/.git/", "/.vs/", "/venv/", "/.venv/", "/Library/", "/testdata/"} {
				if strings.Contains(m.Caminho, proibido) {
					t.Errorf("projeto %q incluiu manifesto de diretorio ignorado: %s", rel, m.Caminho)
				}
			}
		}
	}
}

func TestDescobrirPastaRaizComoProjetoAgrupaMultiplosManifestos(t *testing.T) {
	raiz := t.TempDir()
	escreverArquivo(t, raiz, "package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	escreverArquivo(t, raiz, "requirements.txt", "flask==3.0.0\n")
	escreverArquivo(t, raiz, "Directory.Packages.props", `<Project></Project>`)
	escreverArquivo(t, raiz, "src/App/App.csproj", `<Project></Project>`)

	res, err := Descobrir(raiz)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Projetos) != 1 {
		t.Fatalf("esperado 1 projeto agrupado na raiz, obteve %d: %+v", len(res.Projetos), res.Projetos)
	}
	p := res.Projetos[0]
	if p.Relativo != "." {
		t.Errorf("relativo = %q, esperado .", p.Relativo)
	}
	if len(p.Manifestos) != 4 {
		t.Errorf("esperado 4 manifestos, obteve %+v", p.Manifestos)
	}
	for _, eco := range []string{"npm", "pypi", "nuget"} {
		if !contemTodos(p.Ecossistemas, eco) {
			t.Errorf("ecossistema %q ausente: %v", eco, p.Ecossistemas)
		}
	}
	if !contemTodos(tiposDe(p), TipoNPM, TipoPyPI, TipoCPM, TipoCSProj) {
		t.Errorf("tipos inesperados: %v", tiposDe(p))
	}
}

func TestDescobrirCPMUsaOAncestralMaisProximo(t *testing.T) {
	raiz := t.TempDir()
	escreverArquivo(t, raiz, "Directory.Packages.props", `<Project></Project>`)
	escreverArquivo(t, raiz, "externo/Externo.csproj", `<Project></Project>`)
	escreverArquivo(t, raiz, "modulo/Directory.Packages.props", `<Project></Project>`)
	escreverArquivo(t, raiz, "modulo/sub/Interno.csproj", `<Project></Project>`)

	res, err := Descobrir(raiz)
	if err != nil {
		t.Fatal(err)
	}
	porRel := mapaProjetos(res)
	externo, ok := porRel["."]
	if !ok {
		t.Fatalf("esperado projeto na raiz (CPM externo): %+v", res.Projetos)
	}
	if len(externo.Manifestos) != 2 {
		t.Errorf("projeto raiz deveria ter CPM + Externo.csproj, obteve %+v", externo.Manifestos)
	}
	modulo, ok := porRel["modulo"]
	if !ok {
		t.Fatalf("esperado projeto em modulo: %+v", res.Projetos)
	}
	if len(modulo.Manifestos) != 2 {
		t.Errorf("projeto modulo deveria ter CPM proprio + Interno.csproj, obteve %+v", modulo.Manifestos)
	}
	for _, m := range modulo.Manifestos {
		if strings.Contains(m.Caminho, "externo") {
			t.Errorf("manifesto inesperado em modulo: %+v", m)
		}
	}
}

func TestDescobrirIgnoraCPMSemCsproj(t *testing.T) {
	raiz := t.TempDir()
	escreverArquivo(t, raiz, "vazio/Directory.Packages.props", `<Project></Project>`)
	escreverArquivo(t, raiz, "vazio/README.md", "nada")

	res, err := Descobrir(raiz)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Projetos) != 0 {
		t.Fatalf("esperado nenhum projeto, obteve %+v", res.Projetos)
	}
}

func TestDescobrirSemManifestosRetornaListaVazia(t *testing.T) {
	raiz := t.TempDir()
	escreverArquivo(t, raiz, "docs/README.md", "oi")

	res, err := Descobrir(raiz)
	if err != nil {
		t.Fatal(err)
	}
	if res.Projetos == nil {
		t.Error("Projetos deveria ser slice vazio nao-nil")
	}
	if len(res.Projetos) != 0 {
		t.Fatalf("esperado 0 projetos, obteve %+v", res.Projetos)
	}
}

func TestDescobrirErrosDeEntrada(t *testing.T) {
	if _, err := Descobrir("   "); err == nil {
		t.Error("esperado erro para raiz vazia")
	}
	if _, err := Descobrir(filepath.Join(t.TempDir(), "nao-existe")); err == nil {
		t.Error("esperado erro para caminho inexistente")
	}
	dir := t.TempDir()
	arquivo := filepath.Join(dir, "arquivo.txt")
	if err := os.WriteFile(arquivo, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Descobrir(arquivo); err == nil {
		t.Error("esperado erro para arquivo em vez de diretorio")
	}
}
