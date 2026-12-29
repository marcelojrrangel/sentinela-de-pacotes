// Package descoberta encontra recursivamente projetos suportados pelo Sentinela de Pacotes
// a partir de uma pasta raiz, respeitando diretorios ignorados e agrupando o
// resultado por pasta de projeto.
package descoberta

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Tipos de manifesto reconhecidos pelo Sentinela de Pacotes.
const (
	TipoNPM       = "npm"        // package-lock.json
	TipoPyPI      = "pypi"       // requirements.txt
	TipoNuGetLock = "nuget-lock" // packages.lock.json
	TipoCSProj    = "csproj"     // *.csproj
	TipoCPM       = "cpm"        // Directory.Packages.props
)

// pastasIgnoradas lista, em minusculas, os nomes de diretorio que nunca sao
// percorridos durante a descoberta.
var pastasIgnoradas = map[string]bool{
	".git":         true,
	"node_modules": true,
	"bin":          true,
	"obj":          true,
	".vs":          true,
	"venv":         true,
	".venv":        true,
	"library":      true,
	"testdata":     true,
}

// Manifesto descreve um arquivo de manifesto encontrado na arvore.
type Manifesto struct {
	Tipo    string `json:"tipo"`
	Caminho string `json:"caminho"` // relativo a raiz, com separador '/'
}

// Projeto representa uma pasta de projeto com os manifestos agrupados nela.
type Projeto struct {
	Nome         string      `json:"nome"`
	Caminho      string      `json:"caminho"`  // absoluto
	Relativo     string      `json:"relativo"` // relativo a raiz, com separador '/'; "." para a propria raiz
	Manifestos   []Manifesto `json:"manifestos"`
	Ecossistemas []string    `json:"ecossistemas"`
}

// Resultado reune os projetos descobertos abaixo de uma raiz.
type Resultado struct {
	Raiz     string    `json:"raiz"`
	Projetos []Projeto `json:"projetos"`
	Avisos   []string  `json:"avisos,omitempty"`
}

// Descobrir percorre raiz recursivamente e retorna os projetos agrupados por
// pasta. Diretorios com nomes ignorados (como .git, node_modules e bin) sao
// pulados, inclusive quando aninhados. A raiz informada explicitamente e
// sempre percorrida.
func Descobrir(raiz string) (*Resultado, error) {
	if strings.TrimSpace(raiz) == "" {
		return nil, fmt.Errorf("informe a pasta raiz")
	}
	abs, err := filepath.Abs(raiz)
	if err != nil {
		return nil, fmt.Errorf("resolver caminho: %w", err)
	}
	abs = filepath.Clean(abs)

	info, err := os.Stat(abs)
	switch {
	case os.IsNotExist(err):
		return nil, fmt.Errorf("caminho nao encontrado: %s", abs)
	case err != nil:
		return nil, fmt.Errorf("nao foi possivel acessar o caminho: %w", err)
	case !info.IsDir():
		return nil, fmt.Errorf("o caminho informado nao e um diretorio: %s", abs)
	}

	// manifestosPorDir guarda os manifestos encontrados em cada diretorio.
	manifestosPorDir := make(map[string][]Manifesto)
	cpmPorDir := make(map[string]Manifesto)
	var avisos []string

	err = filepath.WalkDir(abs, func(caminho string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if caminho == abs {
				return walkErr
			}
			avisos = append(avisos, fmt.Sprintf("nao foi possivel acessar %s: %v", caminho, walkErr))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if caminho == abs {
				return nil
			}
			if pastasIgnoradas[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}

		dir := filepath.Dir(caminho)
		rel, relErr := filepath.Rel(abs, caminho)
		if relErr != nil {
			rel = caminho
		}
		rel = filepath.ToSlash(rel)

		tipo := tipoManifesto(d.Name())
		if tipo == "" {
			return nil
		}
		m := Manifesto{Tipo: tipo, Caminho: rel}
		manifestosPorDir[dir] = append(manifestosPorDir[dir], m)
		if tipo == TipoCPM {
			cpmPorDir[dir] = m
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("percorrer arvore: %w", err)
	}

	// Agrupa manifestos:
	// - um .csproj pertence ao Directory.Packages.props mais proximo (inclusive
	//   o proprio diretorio), subindo ate a raiz; sem CPM, o dono e a pasta do
	//   proprio .csproj;
	// - package-lock.json, requirements.txt e packages.lock.json ficam na sua
	//   propria pasta.
	agrupados := make(map[string][]Manifesto)
	dono := func(dir string) string {
		atual := dir
		for {
			if _, ok := cpmPorDir[atual]; ok {
				return atual
			}
			if atual == abs {
				return dir
			}
			pai := filepath.Dir(atual)
			if pai == atual {
				return dir
			}
			atual = pai
		}
	}

	for dir, lista := range manifestosPorDir {
		for _, m := range lista {
			destino := dir
			if m.Tipo == TipoCSProj {
				destino = dono(dir)
			}
			agrupados[destino] = append(agrupados[destino], m)
		}
	}

	projetos := make([]Projeto, 0, len(agrupados))
	for dir, lista := range agrupados {
		// Pasta com apenas Directory.Packages.props e sem nenhum csproj
		// agrupado nao forma um projeto analyzavel.
		if apenasCPM(lista) {
			continue
		}
		sortManifestos(lista)
		rel, relErr := filepath.Rel(abs, dir)
		if relErr != nil {
			rel = dir
		}
		rel = filepath.ToSlash(rel)
		projetos = append(projetos, Projeto{
			Nome:         filepath.Base(dir),
			Caminho:      dir,
			Relativo:     rel,
			Manifestos:   lista,
			Ecossistemas: ecossistemasDe(lista),
		})
	}

	sort.Slice(projetos, func(i, j int) bool {
		ri, rj := strings.ToLower(projetos[i].Relativo), strings.ToLower(projetos[j].Relativo)
		if ri != rj {
			return ri < rj
		}
		return projetos[i].Caminho < projetos[j].Caminho
	})

	return &Resultado{
		Raiz:     abs,
		Projetos: projetos,
		Avisos:   avisos,
	}, nil
}

func tipoManifesto(nome string) string {
	switch {
	case strings.EqualFold(nome, "package-lock.json"):
		return TipoNPM
	case strings.EqualFold(nome, "requirements.txt"):
		return TipoPyPI
	case strings.EqualFold(nome, "packages.lock.json"):
		return TipoNuGetLock
	case strings.EqualFold(nome, "Directory.Packages.props"):
		return TipoCPM
	case strings.EqualFold(filepath.Ext(nome), ".csproj"):
		return TipoCSProj
	default:
		return ""
	}
}

func apenasCPM(lista []Manifesto) bool {
	if len(lista) == 0 {
		return true
	}
	for _, m := range lista {
		if m.Tipo != TipoCPM {
			return false
		}
	}
	return true
}

func sortManifestos(lista []Manifesto) {
	sort.SliceStable(lista, func(i, j int) bool {
		if lista[i].Caminho != lista[j].Caminho {
			return strings.ToLower(lista[i].Caminho) < strings.ToLower(lista[j].Caminho)
		}
		return lista[i].Tipo < lista[j].Tipo
	})
}

func ecossistemasDe(lista []Manifesto) []string {
	vistos := make(map[string]bool)
	for _, m := range lista {
		switch m.Tipo {
		case TipoNPM:
			vistos["npm"] = true
		case TipoPyPI:
			vistos["pypi"] = true
		case TipoNuGetLock, TipoCSProj, TipoCPM:
			vistos["nuget"] = true
		}
	}
	saida := make([]string, 0, len(vistos))
	for eco := range vistos {
		saida = append(saida, eco)
	}
	sort.Strings(saida)
	return saida
}
