package analise

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/descoberta"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

func escrever(t *testing.T, raiz, rel, conteudo string) {
	t.Helper()
	caminho := filepath.Join(raiz, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(caminho), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func packageLockJSON(pacotes map[string]string) string {
	packages := map[string]any{"": map[string]string{"name": "teste"}}
	for nome, versao := range pacotes {
		packages["node_modules/"+nome] = map[string]string{"version": versao}
	}
	dados, _ := json.Marshal(map[string]any{
		"name":            "teste",
		"lockfileVersion": 3,
		"packages":        packages,
	})
	return string(dados)
}

func clienteOSVSimulado(t *testing.T) *osv.Cliente {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			var body struct {
				Queries []struct {
					Package struct {
						Ecosystem string `json:"ecosystem"`
						Name      string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resultados := make([]map[string]any, 0, len(body.Queries))
			for _, q := range body.Queries {
				vulns := []map[string]string{}
				if q.Package.Ecosystem == "npm" && q.Package.Name == "lodash" && q.Version == "4.17.20" {
					vulns = append(vulns, map[string]string{"id": "GHSA-test-0001"})
				}
				resultados = append(resultados, map[string]any{"vulns": vulns})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": resultados})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-test-0001":
			_, _ = io.WriteString(w, `{
				"id":"GHSA-test-0001",
				"summary":"Prototype pollution em lodash",
				"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
				"affected":[{
					"package":{"ecosystem":"npm","name":"lodash"},
					"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]
				}]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cliente := osv.NewClient()
	cliente.BaseURL = srv.URL
	cliente.HTTP = srv.Client()
	return cliente
}

func TestAnalisarRaizAgrupaProjetosETotais(t *testing.T) {
	raiz := t.TempDir()
	escrever(t, raiz, "app-vuln/package-lock.json", packageLockJSON(map[string]string{"lodash": "4.17.20"}))
	escrever(t, raiz, "app-limpo/package-lock.json", packageLockJSON(map[string]string{"left-pad": "1.3.0"}))
	escrever(t, raiz, "api-py/requirements.txt", "requests==2.31.0\n")
	// Ignorados nao podem entrar nos totais.
	escrever(t, raiz, "node_modules/x/package-lock.json", packageLockJSON(map[string]string{"lodash": "4.17.20"}))
	escrever(t, raiz, "testdata/x/requirements.txt", "requests==2.0.0\n")

	var eventos []Progresso
	v, err := AnalisarRaiz(raiz, clienteOSVSimulado(t), func(p Progresso) {
		eventos = append(eventos, p)
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(v.Projetos) != 3 {
		t.Fatalf("esperado 3 projetos agrupados, obteve %d: %+v", len(v.Projetos), v.Projetos)
	}
	esperadaOrdem := []string{"api-py", "app-limpo", "app-vuln"}
	for i, rel := range esperadaOrdem {
		if v.Projetos[i].Relativo != rel {
			t.Errorf("projeto[%d] = %q, esperado %q", i, v.Projetos[i].Relativo, rel)
		}
	}

	if v.Totais.Projetos != 3 || v.Totais.ProjetosVerde != 2 || v.Totais.ProjetosAmarelo != 1 ||
		v.Totais.ProjetosVermelho != 0 || v.Totais.ProjetosInconclusivo != 0 || v.Totais.ProjetosErro != 0 {
		t.Errorf("totais de projetos inesperados: %+v", v.Totais)
	}
	if v.Totais.Pacotes != 3 || v.Totais.PacotesVulneraveis != 1 || v.Totais.Vulnerabilidades != 1 || v.Totais.Reparos != 1 {
		t.Errorf("totais de pacotes inesperados: %+v", v.Totais)
	}
	if v.Semaforo != relatorio.Amarelo {
		t.Errorf("semaforo geral = %q, esperado amarelo", v.Semaforo)
	}

	porRel := map[string]ProjetoVarredura{}
	for _, p := range v.Projetos {
		porRel[p.Relativo] = p
	}
	vuln := porRel["app-vuln"]
	if vuln.Semaforo != relatorio.Amarelo || vuln.TotalPacotes != 1 || vuln.TotalVulnerabilidades != 1 || vuln.TotalReparos != 1 {
		t.Errorf("projeto app-vuln inesperado: %+v", vuln)
	}
	if len(vuln.Pacotes) != 1 || vuln.Pacotes[0].VersaoSeguraSugerida != "4.17.21" {
		t.Errorf("reparo do app-vuln inesperado: %+v", vuln.Pacotes)
	}
	if !contemManifesto(vuln.Manifestos, descoberta.TipoNPM, "app-vuln/package-lock.json") {
		t.Errorf("manifesto npm ausente em app-vuln: %+v", vuln.Manifestos)
	}
	if limpo := porRel["app-limpo"]; limpo.Semaforo != relatorio.Verde || limpo.TotalPacotes != 1 {
		t.Errorf("projeto app-limpo inesperado: %+v", limpo)
	}
	if py := porRel["api-py"]; py.Semaforo != relatorio.Verde || py.TotalPacotes != 1 || len(py.Ecossistemas) != 1 || py.Ecossistemas[0] != "pypi" {
		t.Errorf("projeto api-py inesperado: %+v", py)
	}

	if len(eventos) < 3 {
		t.Fatalf("poucos eventos de progresso: %+v", eventos)
	}
	if eventos[0].Fase != FaseDescoberta || eventos[0].Total != 3 {
		t.Errorf("primeiro evento inesperado: %+v", eventos[0])
	}
	ultimo := eventos[len(eventos)-1]
	if ultimo.Fase != FaseConcluida || ultimo.Total != 3 || ultimo.Analisados != 3 {
		t.Errorf("ultimo evento inesperado: %+v", ultimo)
	}
	vistosProjeto := 0
	for _, e := range eventos {
		if e.Fase == FaseAnalise && e.Atual != "" {
			vistosProjeto++
		}
	}
	if vistosProjeto == 0 {
		t.Errorf("nenhum evento de analise por projeto: %+v", eventos)
	}
}

func TestAnalisarRaizSemProjetos(t *testing.T) {
	raiz := t.TempDir()
	escrever(t, raiz, "docs/README.md", "nada")
	v, err := AnalisarRaiz(raiz, clienteOSVSimulado(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Semaforo != relatorio.Inconclusivo {
		t.Errorf("semaforo = %q, esperado inconclusivo", v.Semaforo)
	}
	if v.Totais.Projetos != 0 || len(v.Projetos) != 0 {
		t.Errorf("esperado varredura vazia: %+v", v)
	}
}

func TestAnalisarRaizRegistraErroPorProjetoEContinua(t *testing.T) {
	raiz := t.TempDir()
	escrever(t, raiz, "quebrado/package-lock.json", "{invalido")
	escrever(t, raiz, "valido/package-lock.json", packageLockJSON(map[string]string{"left-pad": "1.3.0"}))

	v, err := AnalisarRaiz(raiz, clienteOSVSimulado(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Projetos) != 2 {
		t.Fatalf("esperado 2 projetos, obteve %+v", v.Projetos)
	}
	porRel := map[string]ProjetoVarredura{}
	for _, p := range v.Projetos {
		porRel[p.Relativo] = p
	}
	if q := porRel["quebrado"]; q.Semaforo != relatorio.Semaforo("erro") || q.Erro == "" || q.TotalPacotes != 0 {
		t.Errorf("projeto quebrado inesperado: %+v", q)
	}
	if p := porRel["valido"]; p.Semaforo != relatorio.Verde || p.TotalPacotes != 1 || p.Erro != "" {
		t.Errorf("projeto valido inesperado: %+v", p)
	}
	if v.Totais.Projetos != 2 || v.Totais.ProjetosErro != 1 || v.Totais.ProjetosVerde != 1 {
		t.Errorf("totais inesperados: %+v", v.Totais)
	}
	if v.Semaforo != relatorio.Inconclusivo {
		t.Errorf("semaforo geral = %q, esperado inconclusivo (verde + erro)", v.Semaforo)
	}
}

func TestAnalisarRaizErroDeDescoberta(t *testing.T) {
	if _, err := AnalisarRaiz(filepath.Join(t.TempDir(), "nao-existe"), clienteOSVSimulado(t), nil); err == nil {
		t.Fatal("esperado erro para raiz inexistente")
	}
}

func contemManifesto(lista []descoberta.Manifesto, tipo, caminho string) bool {
	for _, m := range lista {
		if m.Tipo == tipo && m.Caminho == caminho {
			return true
		}
	}
	return false
}
