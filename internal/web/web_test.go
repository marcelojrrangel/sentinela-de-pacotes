package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

type respostaAnaliseTeste struct {
	Projeto               string                   `json:"projeto"`
	Semaforo              string                   `json:"semaforo"`
	TotalVulnerabilidades int                      `json:"total_vulnerabilidades"`
	Pacotes               []relatorio.PacoteResumo `json:"pacotes"`
	Avisos                []string                 `json:"avisos"`
}

func requisitar(h http.Handler, metodo, alvo, corpo string) *httptest.ResponseRecorder {
	var leitor io.Reader
	if corpo != "" {
		leitor = strings.NewReader(corpo)
	}
	req := httptest.NewRequest(metodo, alvo, leitor)
	if corpo != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func corpoJSONCaminho(t *testing.T, caminho string) string {
	t.Helper()
	dados, err := json.Marshal(map[string]string{"caminho": caminho})
	if err != nil {
		t.Fatal(err)
	}
	return string(dados)
}

func criarProjetoNPM(t *testing.T, pacotes map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	packages := map[string]any{"": map[string]string{"name": "projeto-teste"}}
	for nome, versao := range pacotes {
		packages["node_modules/"+nome] = map[string]string{"version": versao}
	}
	lock := map[string]any{
		"name":            "projeto-teste",
		"lockfileVersion": 3,
		"packages":        packages,
	}
	dados, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), dados, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func servidorOSVSimulado(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var detalhesChamados atomic.Int32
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
			detalhesChamados.Add(1)
			_, _ = io.WriteString(w, `{
				"id": "GHSA-test-0001",
				"summary": "Prototype pollution em lodash",
				"severity": [{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
				"affected": [{
					"package": {"ecosystem":"npm","name":"lodash"},
					"ranges": [{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]
				}]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &detalhesChamados
}

func TestPaginaInicialEmbutida(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	rec := requisitar(h, http.MethodGet, "/", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, esperado text/html", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Error("Content-Security-Policy ausente")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("X-Content-Type-Options ausente")
	}

	corpo := rec.Body.String()
	for _, marcador := range []string{
		"Vigia Supply Chain",
		"Escanear",
		"id=\"form-scan\"",
		"id=\"caminho\"",
		"id=\"semaforo\"",
		"id=\"tabela-reparos\"",
		"Copiar",
		"/api/analise",
	} {
		if !strings.Contains(corpo, marcador) {
			t.Errorf("pagina nao contem %q", marcador)
		}
	}
}

func TestRotaDesconhecidaEArgumentosInvalidos(t *testing.T) {
	h := NovoHandler(nil).Rotas()

	if rec := requisitar(h, http.MethodGet, "/nao-existe", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET /nao-existe status = %d, esperado 404", rec.Code)
	}
	if rec := requisitar(h, http.MethodGet, "/api/analise", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /api/analise status = %d, esperado 405", rec.Code)
	}
	if rec := requisitar(h, http.MethodPost, "/", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / status = %d, esperado 405", rec.Code)
	}
}

func TestAnaliseSucessoComMockOSV(t *testing.T) {
	srvOSV, detalhesChamados := servidorOSVSimulado(t)
	cliente := osv.NewClient()
	cliente.BaseURL = srvOSV.URL
	cliente.HTTP = srvOSV.Client()
	h := NovoHandler(cliente).Rotas()

	dir := criarProjetoNPM(t, map[string]string{
		"lodash":   "4.17.20",
		"left-pad": "1.3.0",
	})
	rec := requisitar(h, http.MethodPost, "/api/analise", corpoJSONCaminho(t, dir))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, corpo = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, esperado no-store", cc)
	}

	var resp respostaAnaliseTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}

	absEsperado, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Projeto != absEsperado {
		t.Errorf("projeto = %q, esperado %q", resp.Projeto, absEsperado)
	}
	if resp.Semaforo != string(relatorio.Amarelo) {
		t.Errorf("semaforo = %q, esperado amarelo", resp.Semaforo)
	}
	if resp.TotalVulnerabilidades != 1 {
		t.Errorf("total vulnerabilidades = %d, esperado 1", resp.TotalVulnerabilidades)
	}
	if len(resp.Pacotes) != 2 {
		t.Fatalf("esperado 2 pacotes, obteve %d", len(resp.Pacotes))
	}

	p := resp.Pacotes[0]
	if p.Nome != "lodash" || p.Versao != "4.17.20" {
		t.Errorf("pacote vulneravel inesperado: %+v", p)
	}
	if p.VersaoSeguraSugerida != "4.17.21" {
		t.Errorf("versao segura = %q, esperado 4.17.21", p.VersaoSeguraSugerida)
	}
	if p.ComandoAtualizacao != "npm install lodash@4.17.21" {
		t.Errorf("comando = %q", p.ComandoAtualizacao)
	}
	if p.SeveridadeMaxima != "critica" || p.PontuacaoMaximaCVSS != 9.8 {
		t.Errorf("severidade inesperada: %+v", p)
	}
	if len(p.Vulnerabilidades) != 1 || p.Vulnerabilidades[0].Sumario != "Prototype pollution em lodash" {
		t.Errorf("vulnerabilidades inesperadas: %+v", p.Vulnerabilidades)
	}
	if resp.Pacotes[1].Nome != "left-pad" || len(resp.Pacotes[1].Vulnerabilidades) != 0 {
		t.Errorf("pacote limpo inesperado: %+v", resp.Pacotes[1])
	}

	// Uma segunda varredura deve reutilizar o cache de detalhes do cliente OSV.
	rec2 := requisitar(h, http.MethodPost, "/api/analise", corpoJSONCaminho(t, dir))
	if rec2.Code != http.StatusOK {
		t.Fatalf("segunda varredura status = %d, corpo = %s", rec2.Code, rec2.Body.String())
	}
	if detalhesChamados.Load() != 1 {
		t.Errorf("detalhes OSV chamados %d vezes, esperado 1 (cache)", detalhesChamados.Load())
	}
}

func TestAnaliseSemInventarioInconclusivo(t *testing.T) {
	srvOSV, _ := servidorOSVSimulado(t)
	cliente := osv.NewClient()
	cliente.BaseURL = srvOSV.URL
	cliente.HTTP = srvOSV.Client()
	h := NovoHandler(cliente).Rotas()

	dir := t.TempDir()
	rec := requisitar(h, http.MethodPost, "/api/analise", corpoJSONCaminho(t, dir))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, corpo = %s", rec.Code, rec.Body.String())
	}
	var resp respostaAnaliseTeste
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Semaforo != string(relatorio.Inconclusivo) {
		t.Errorf("semaforo = %q, esperado inconclusivo", resp.Semaforo)
	}
	if resp.TotalVulnerabilidades != 0 || len(resp.Pacotes) != 0 {
		t.Errorf("esperado relatorio vazio, obteve %+v", resp)
	}
}

func TestAnaliseEntradasInvalidas(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	dir := t.TempDir()
	arquivo := filepath.Join(dir, "arquivo.txt")
	if err := os.WriteFile(arquivo, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	casos := []struct {
		nome   string
		corpo  string
		contem string
	}{
		{"corpo vazio", "", "corpo vazio"},
		{"json invalido", "{", "JSON invalido"},
		{"campo desconhecido", `{"caminho":"x","extra":1}`, "JSON invalido"},
		{"json extra", `{"caminho":"x"}{"caminho":"y"}`, "apenas um objeto"},
		{"caminho vazio", `{"caminho":"   "}`, "informe o caminho"},
		{"caminho inexistente", corpoJSONCaminho(t, filepath.Join(dir, "nao-existe")), "caminho nao encontrado"},
		{"caminho arquivo", corpoJSONCaminho(t, arquivo), "nao e um diretorio"},
	}

	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			rec := requisitar(h, http.MethodPost, "/api/analise", c.corpo)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, esperado 400; corpo = %s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q", ct)
			}
			var resp respostaErro
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("JSON de erro invalido: %v", err)
			}
			if !strings.Contains(resp.Erro, c.contem) {
				t.Errorf("erro = %q, esperado conter %q", resp.Erro, c.contem)
			}
		})
	}
}

func TestAnaliseErroOSVRetornaMensagemClara(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "indisponivel", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cliente := osv.NewClient()
	cliente.BaseURL = srv.URL
	cliente.HTTP = srv.Client()
	h := NovoHandler(cliente).Rotas()

	dir := criarProjetoNPM(t, map[string]string{"lodash": "4.17.20"})
	rec := requisitar(h, http.MethodPost, "/api/analise", corpoJSONCaminho(t, dir))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, esperado 502; corpo = %s", rec.Code, rec.Body.String())
	}
	var resp respostaErro
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON de erro invalido: %v", err)
	}
	if !strings.Contains(resp.Erro, "erro ao analisar o projeto") || !strings.Contains(resp.Erro, "consultar OSV") {
		t.Errorf("erro = %q, esperado mensagem clara sobre OSV", resp.Erro)
	}
}

func TestNovoServidorRestritoAoLoopback(t *testing.T) {
	srv := NovoServidor(nil)
	if srv.Addr != "127.0.0.1:8770" {
		t.Errorf("Addr = %q, esperado 127.0.0.1:8770", srv.Addr)
	}
	if EnderecoPadrao != "127.0.0.1:8770" {
		t.Errorf("EnderecoPadrao = %q", EnderecoPadrao)
	}
	if srv.Handler == nil {
		t.Error("Handler nil")
	}
	if srv.ReadHeaderTimeout <= 0 {
		t.Error("ReadHeaderTimeout deveria ser positivo")
	}

	// Sanidade: o handler do servidor responde na pagina raiz.
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("GET / no servidor status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), EnderecoPadrao) {
		t.Errorf("pagina deveria exibir o endereco local %s", EnderecoPadrao)
	}
}
