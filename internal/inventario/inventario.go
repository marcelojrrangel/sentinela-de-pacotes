package inventario

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Inventario reúne todos os componentes de um projeto.
type Inventario struct {
	Projeto       string   `json:"projeto"`
	NPM           []Pacote `json:"npm"`
	Python        []Pacote `json:"python"`
	VSCodeExtensoes []string `json:"vscode_extensoes"`
}

// Pacote representa um pacote de dependência com nome e versão.
type Pacote struct {
	Nome    string `json:"nome"`
	Versao  string `json:"versao"`
	Origem  string `json:"origem"`
}

// Ler varre o diretorio do projeto e monta o inventario de dependencias.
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

	extensoes, err := listarExtensoesVSCode()
	if err != nil {
		// Falha na lista de extensoes nao bloqueia o inventario.
		extensoes = nil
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
		LockfileVersion int               `json:"lockfileVersion"`
		Dependencies    map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}

	var v2 struct {
		LockfileVersion int                  `json:"lockfileVersion"`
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
