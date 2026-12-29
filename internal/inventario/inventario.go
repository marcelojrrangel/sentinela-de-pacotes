package inventario

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Inventario reúne todos os componentes de um projeto.
type Inventario struct {
	Projeto         string   `json:"projeto"`
	NPM             []Pacote `json:"npm"`
	Python          []Pacote `json:"python"`
	NuGet           []Pacote `json:"nuget"`
	VSCodeExtensoes []string `json:"vscode_extensoes"`
}

// Pacote representa um pacote de dependência com nome e versão.
type Pacote struct {
	Nome      string `json:"nome"`
	Versao    string `json:"versao"`
	Origem    string `json:"origem"`
	Framework string `json:"framework,omitempty"`
	Tipo      string `json:"tipo,omitempty"`
	Resolvido string `json:"resolvido,omitempty"`
}

// listarExtensoesVSCodeFunc e o listador de extensoes usado por
// LerComExtensoesVSCode. Fica atras de var para testes do pacote poderem
// substitui-lo sem depender do binario `code` no PATH.
var listarExtensoesVSCodeFunc = listarExtensoesVSCode

// Ler varre o diretorio do projeto e monta o inventario de dependencias.
// Ler nao executa `code --list-extensions`: extensoes do VS Code sao
// opcionais e caras (processo externo por projeto), por isso ficam fora
// do caminho quente. Quem quiser a lista usa LerComExtensoesVSCode.
func Ler(projeto string) (*Inventario, error) {
	inv := &Inventario{Projeto: projeto}

	npm, err := lerPackageLock(filepath.Join(projeto, "package-lock.json"))
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	inv.NPM = npm

	python, err := lerRequirements(filepath.Join(projeto, "requirements.txt"))
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("requirements.txt: %w", err)
	}
	inv.Python = python

	nuget, err := lerNuGet(projeto)
	if err != nil {
		return nil, fmt.Errorf("nuget: %w", err)
	}
	inv.NuGet = nuget

	return inv, nil
}

// LerComExtensoesVSCode e Ler acrescido da lista de extensoes do VS Code,
// obtida sob demanda via listarExtensoesVSCodeFunc. Falha ao listar nao
// bloqueia o inventario (VSCodeExtensoes fica nil), como no Ler antigo.
func LerComExtensoesVSCode(projeto string) (*Inventario, error) {
	inv, err := Ler(projeto)
	if err != nil {
		return nil, err
	}
	extensoes, err := listarExtensoesVSCodeFunc()
	if err != nil {
		return inv, nil
	}
	inv.VSCodeExtensoes = extensoes
	return inv, nil
}

// lerPackageLock extrai pacotes de um package-lock.json (lockfileVersion 1 ou 2+).
func lerPackageLock(caminho string) ([]Pacote, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}

	var v1 struct {
		LockfileVersion int `json:"lockfileVersion"`
		Dependencies    map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}

	var v2 struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}

	if err := json.Unmarshal(dados, &v1); err == nil && v1.LockfileVersion == 1 {
		pacotes := make([]Pacote, 0, len(v1.Dependencies))
		for nome, dep := range v1.Dependencies {
			pacotes = append(pacotes, Pacote{Nome: nome, Versao: dep.Version, Origem: "npm"})
		}
		return pacotes, nil
	}

	if err := json.Unmarshal(dados, &v2); err == nil {
		pacotes := make([]Pacote, 0, len(v2.Packages))
		for caminho, pkg := range v2.Packages {
			if caminho == "" || !strings.HasPrefix(caminho, "node_modules/") {
				continue
			}
			nome := strings.TrimPrefix(caminho, "node_modules/")
			pacotes = append(pacotes, Pacote{Nome: nome, Versao: pkg.Version, Origem: "npm"})
		}
		return pacotes, nil
	}

	return nil, fmt.Errorf("nao foi possivel interpretar package-lock.json")
}

// lerRequirements extrai pacotes de um requirements.txt (nome==versao).
func lerRequirements(caminho string) ([]Pacote, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}

	linhas := strings.Split(string(dados), "\n")
	pacotes := make([]Pacote, 0, len(linhas))
	for _, linha := range linhas {
		linha = strings.TrimSpace(linha)
		if linha == "" || strings.HasPrefix(linha, "#") {
			continue
		}
		nome, versao, _ := strings.Cut(linha, "==")
		nome = strings.TrimSpace(nome)
		versao = strings.TrimSpace(versao)
		pacotes = append(pacotes, Pacote{Nome: nome, Versao: versao, Origem: "pypi"})
	}
	return pacotes, nil
}

// lerNuGet varre o projeto em busca de packages.lock.json e .csproj.
// Quando um diretorio possui packages.lock.json, ele tem prioridade sobre os
// .csproj daquele diretorio. Sem lock, os PackageReference dos .csproj sao lidos.
func lerNuGet(projeto string) ([]Pacote, error) {
	info, err := os.Stat(projeto)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}

	var locks []string
	var csprojs []string
	err = filepath.WalkDir(projeto, func(caminho string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if caminho == projeto {
				return nil
			}
			switch d.Name() {
			case "bin", "obj", ".git", ".vs", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case d.Name() == "packages.lock.json":
			locks = append(locks, caminho)
		case strings.EqualFold(filepath.Ext(d.Name()), ".csproj"):
			csprojs = append(csprojs, caminho)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Strings(locks)
	sort.Strings(csprojs)

	pacotes := make([]Pacote, 0)
	vistos := make(map[string]bool)
	adicionar := func(lista []Pacote) {
		for _, p := range lista {
			chave := strings.ToLower(p.Nome) + "|" + p.Versao + "|" + p.Framework
			if vistos[chave] {
				continue
			}
			vistos[chave] = true
			pacotes = append(pacotes, p)
		}
	}

	dirsComLock := make(map[string]bool)
	for _, caminho := range locks {
		lista, err := lerPackagesLock(caminho)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		adicionar(lista)
		dirsComLock[filepath.Dir(caminho)] = true
	}

	cacheCentrais := make(map[string]map[string]string)
	for _, caminho := range csprojs {
		if dirsComLock[filepath.Dir(caminho)] {
			continue
		}
		centrais, err := versoesCentraisParaDir(filepath.Dir(caminho), cacheCentrais)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		lista, err := lerCSProjComVersoesCentrais(caminho, centrais)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		adicionar(lista)
	}

	return pacotes, nil
}

// lerDirectoryPackagesProps extrai as versoes centrais (PackageVersion Include/Version)
// de um Directory.Packages.props.
func lerDirectoryPackagesProps(caminho string) (map[string]string, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}

	var arquivo struct {
		ItemGroups []struct {
			PackageVersions []struct {
				Include     string `xml:"Include,attr"`
				Update      string `xml:"Update,attr"`
				Version     string `xml:"Version,attr"`
				VersionElem string `xml:"Version"`
			} `xml:"PackageVersion"`
		} `xml:"ItemGroup"`
	}
	if err := xml.Unmarshal(dados, &arquivo); err != nil {
		return nil, fmt.Errorf("nao foi possivel interpretar Directory.Packages.props: %w", err)
	}

	versoes := make(map[string]string)
	for _, grupo := range arquivo.ItemGroups {
		for _, pv := range grupo.PackageVersions {
			nome := strings.TrimSpace(pv.Include)
			if nome == "" {
				nome = strings.TrimSpace(pv.Update)
			}
			versao := strings.TrimSpace(pv.Version)
			if versao == "" {
				versao = strings.TrimSpace(pv.VersionElem)
			}
			if nome == "" || versao == "" || strings.Contains(versao, "$(") {
				continue
			}
			versoes[strings.ToLower(nome)] = versao
		}
	}
	return versoes, nil
}

// versoesCentraisParaDir procura Directory.Packages.props no diretorio informado
// e, subindo a arvore de diretorios, usa o mais proximo encontrado.
// O resultado e cacheado por diretorio de origem (o cache pode ser nil).
func versoesCentraisParaDir(dir string, cache map[string]map[string]string) (map[string]string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if cache != nil {
		if versoes, ok := cache[abs]; ok {
			return versoes, nil
		}
	}

	atual := abs
	for {
		caminho := filepath.Join(atual, "Directory.Packages.props")
		info, err := os.Stat(caminho)
		switch {
		case err == nil && !info.IsDir():
			versoes, err := lerDirectoryPackagesProps(caminho)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", caminho, err)
			}
			if cache != nil {
				cache[abs] = versoes
			}
			return versoes, nil
		case err != nil && !os.IsNotExist(err):
			return nil, err
		}
		pai := filepath.Dir(atual)
		if pai == atual {
			break
		}
		atual = pai
	}

	vazio := make(map[string]string)
	if cache != nil {
		cache[abs] = vazio
	}
	return vazio, nil
}

// lerPackagesLock extrai dependencias de um packages.lock.json do NuGet.
// O formato agrupa dependencias por framework (TargetFramework) e traz
// type (Direct/Transitive), resolved e requested para cada pacote.
func lerPackagesLock(caminho string) ([]Pacote, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}

	var lock struct {
		Version      int `json:"version"`
		Dependencies map[string]map[string]struct {
			Type      string `json:"type"`
			Requested string `json:"requested"`
			Resolved  string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(dados, &lock); err != nil {
		return nil, fmt.Errorf("nao foi possivel interpretar packages.lock.json: %w", err)
	}

	frameworks := make([]string, 0, len(lock.Dependencies))
	for fw := range lock.Dependencies {
		frameworks = append(frameworks, fw)
	}
	sort.Strings(frameworks)

	pacotes := make([]Pacote, 0)
	for _, fw := range frameworks {
		deps := lock.Dependencies[fw]
		nomes := make([]string, 0, len(deps))
		for nome := range deps {
			nomes = append(nomes, nome)
		}
		sort.Strings(nomes)
		for _, nome := range nomes {
			dep := deps[nome]
			versao := strings.TrimSpace(dep.Resolved)
			if versao == "" {
				versao = strings.TrimSpace(dep.Requested)
			}
			if versao == "" {
				continue
			}
			pacotes = append(pacotes, Pacote{
				Nome:      nome,
				Versao:    versao,
				Origem:    "nuget",
				Framework: fw,
				Tipo:      dep.Type,
				Resolvido: dep.Resolved,
			})
		}
	}
	return pacotes, nil
}

// lerCSProj extrai PackageReference (Include/Version) de um arquivo .csproj.
func lerCSProj(caminho string) ([]Pacote, error) {
	return lerCSProjComVersoesCentrais(caminho, nil)
}

// lerCSProjComVersoesCentrais extrai PackageReference de um .csproj e resolve
// referencias sem Version usando as versoes centrais do Directory.Packages.props.
func lerCSProjComVersoesCentrais(caminho string, centrais map[string]string) ([]Pacote, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}

	var projeto struct {
		ItemGroups []struct {
			PackageReferences []struct {
				Include         string `xml:"Include,attr"`
				Version         string `xml:"Version,attr"`
				VersionOverride string `xml:"VersionOverride,attr"`
				VersionElem     string `xml:"Version"`
			} `xml:"PackageReference"`
		} `xml:"ItemGroup"`
	}
	if err := xml.Unmarshal(dados, &projeto); err != nil {
		return nil, fmt.Errorf("nao foi possivel interpretar csproj: %w", err)
	}

	pacotes := make([]Pacote, 0)
	for _, grupo := range projeto.ItemGroups {
		for _, ref := range grupo.PackageReferences {
			nome := strings.TrimSpace(ref.Include)
			if nome == "" {
				continue
			}
			versao := strings.TrimSpace(ref.Version)
			if versao == "" {
				versao = strings.TrimSpace(ref.VersionElem)
			}
			if versao == "" {
				versao = strings.TrimSpace(ref.VersionOverride)
			}
			if versao == "" && centrais != nil {
				versao = strings.TrimSpace(centrais[strings.ToLower(nome)])
			}
			if versao == "" || strings.Contains(versao, "$(") {
				continue
			}
			pacotes = append(pacotes, Pacote{
				Nome:   nome,
				Versao: versao,
				Origem: "nuget",
				Tipo:   "Direct",
			})
		}
	}

	sort.Slice(pacotes, func(i, j int) bool {
		return strings.ToLower(pacotes[i].Nome) < strings.ToLower(pacotes[j].Nome)
	})
	return pacotes, nil
}

// listarExtensoesVSCode executa code --list-extensions e retorna a lista.
func listarExtensoesVSCode() ([]string, error) {
	cmd := exec.Command("code", "--list-extensions")
	sair, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	texto := strings.TrimSpace(string(sair))
	if texto == "" {
		return nil, nil
	}
	return strings.Split(texto, "\n"), nil
}
