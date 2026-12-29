package web

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type unidadeInfo struct {
	Caminho     string `json:"caminho"`
	Nome        string `json:"nome"`
	Rotulo      string `json:"rotulo"`
	LivresBytes uint64 `json:"livresBytes"`
}

type pastaInfo struct {
	Nome      string   `json:"nome"`
	Caminho   string   `json:"caminho"`
	Oculta    bool     `json:"oculta"`
	TemFilhos bool     `json:"temFilhos"`
	Badges    []string `json:"badges,omitempty"`
}

type respostaUnidades struct {
	Unidades []unidadeInfo `json:"unidades"`
}

type respostaListar struct {
	Caminho string      `json:"caminho"`
	Pastas  []pastaInfo `json:"pastas"`
}

func (h *Handler) listarUnidades(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	unidades := listarUnidadesSistema()
	if unidades == nil {
		unidades = []unidadeInfo{}
	}
	escreverJSON(w, http.StatusOK, respostaUnidades{Unidades: unidades})
}

func (h *Handler) listarPastas(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	caminho := strings.TrimSpace(r.URL.Query().Get("caminho"))
	if caminho == "" {
		responderErro(w, http.StatusBadRequest, "informe o parametro 'caminho'")
		return
	}

	info, err := os.Stat(caminho)
	switch {
	case os.IsNotExist(err):
		responderErro(w, http.StatusNotFound, "caminho nao encontrado: "+caminho)
		return
	case err != nil:
		if os.IsPermission(err) {
			responderErro(w, http.StatusForbidden, "sem permissao para acessar: "+caminho)
			return
		}
		responderErro(w, http.StatusBadRequest, "nao foi possivel acessar o caminho: "+err.Error())
		return
	case !info.IsDir():
		responderErro(w, http.StatusBadRequest, "o caminho informado nao e um diretorio: "+caminho)
		return
	}

	abs, err := filepath.Abs(caminho)
	if err != nil {
		abs = caminho
	}
	abs = filepath.Clean(abs)

	mostrarOcultas := r.URL.Query().Get("ocultas") == "1"

	entradas, err := os.ReadDir(abs)
	if err != nil {
		if os.IsPermission(err) {
			responderErro(w, http.StatusForbidden, "sem permissao para listar: "+abs)
			return
		}
		if os.IsNotExist(err) {
			responderErro(w, http.StatusNotFound, "caminho nao encontrado: "+abs)
			return
		}
		responderErro(w, http.StatusBadRequest, "nao foi possivel listar o diretorio: "+err.Error())
		return
	}

	pastas := make([]pastaInfo, 0, len(entradas))
	for _, e := range entradas {
		if !e.IsDir() {
			continue
		}
		nome := e.Name()
		oculta := pastaOculta(nome)
		if !mostrarOcultas && oculta {
			continue
		}
		caminhoFilho := filepath.Join(abs, nome)
		temFilhos, badges := inspecionarSubpasta(caminhoFilho)
		pastas = append(pastas, pastaInfo{
			Nome:      nome,
			Caminho:   caminhoFilho,
			Oculta:    oculta,
			TemFilhos: temFilhos,
			Badges:    badges,
		})
	}

	sort.Slice(pastas, func(i, j int) bool {
		li := strings.ToLower(pastas[i].Nome)
		lj := strings.ToLower(pastas[j].Nome)
		if li == lj {
			return pastas[i].Nome < pastas[j].Nome
		}
		return li < lj
	})

	escreverJSON(w, http.StatusOK, respostaListar{Caminho: abs, Pastas: pastas})
}

func pastaOculta(nome string) bool {
	if strings.HasPrefix(nome, ".") {
		return true
	}
	return pastaOcultaSistema(nome)
}

// inspecionarSubpasta faz checagem barata (um nivel) para saber se ha subpastas
// e coleta badges por presenca direta de arquivos conhecidos na propria pasta.
// Em caso de erro de permissao/leitura, assume temFilhos=true para nao esconder
// pastas potencialmente navegaveis.
func inspecionarSubpasta(caminho string) (bool, []string) {
	f, err := os.Open(caminho)
	if err != nil {
		return true, badgesDiretos(caminho)
	}
	defer f.Close()

	temFilhos := false
	temDotnet := false
	// Le em lotes para evitar travar em diretorios enormes.
	for {
		lote, err := f.ReadDir(256)
		for _, e := range lote {
			nome := e.Name()
			if e.IsDir() {
				temFilhos = true
			} else if !temDotnet && strings.HasSuffix(strings.ToLower(nome), ".csproj") {
				temDotnet = true
			}
			// Se ja sabemos que tem filhos e ja achamos dotnet (ou nao importa),
			// podemos parar cedo? ainda precisamos saber dotnet pode aparecer depois;
			// mas podemos parar se temFilhos e (temDotnet ou ja decidimos badges fixos).
			// Para manter barato, se ja achou filhos e dotnet, encerra.
			if temFilhos && temDotnet {
				return true, montarBadges(caminho, temDotnet)
			}
		}
		if err != nil {
			// io.EOF ou erro parcial: retorna o que ja sabe.
			break
		}
		if len(lote) == 0 {
			break
		}
		// Se ja tem filhos e nao achou dotnet ainda, continua lendo para procurar csproj?
		// Isso pode ser caro. Limite: se ja leu bastante e achou filhos, faz stat so dos fixos.
		// Mas precisamos ser corretos para o badge dotnet "na leitura direta ja feita".
		// Como estamos na leitura direta, aproveitamos; se ficar caro, o limite natural e o fim do dir.
	}

	return temFilhos, montarBadges(caminho, temDotnet)
}

func badgesDiretos(caminho string) []string {
	return montarBadges(caminho, temCSProj(caminho))
}

func montarBadges(caminho string, temDotnet bool) []string {
	var badges []string
	if existeFilho(caminho, ".git") {
		badges = append(badges, "git")
	}
	if existeFilho(caminho, "go.mod") {
		badges = append(badges, "go")
	}
	if existeFilho(caminho, "package.json") {
		badges = append(badges, "npm")
	}
	if existeFilho(caminho, "requirements.txt") {
		badges = append(badges, "py")
	}
	if temDotnet {
		badges = append(badges, "dotnet")
	}
	return badges
}

func existeFilho(dir, nome string) bool {
	_, err := os.Stat(filepath.Join(dir, nome))
	return err == nil
}

func temCSProj(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	for {
		lote, err := f.ReadDir(256)
		for _, e := range lote {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".csproj") {
				return true
			}
		}
		if err != nil || len(lote) == 0 {
			return false
		}
	}
}
