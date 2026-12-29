package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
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
		"Sentinela de Pacotes",
		"Varrer projetos",
		"id=\"form-scan\"",
		"id=\"caminho\"",
		"id=\"semaforo\"",
		"id=\"progresso\"",
		"id=\"lista-projetos\"",
		"id=\"btn-export-html\"",
		"id=\"btn-export-json\"",
		"Exportar HTML",
		"Baixar JSON",
		"Copiar",
		"/api/varrer",
		"Corrigir este projeto",
		"id=\"modal-correcao\"",
		"id=\"modal-correcao-fechar\"",
		"id=\"modal-corrigir-projeto\"",
		"id=\"modal-corrigir-recursivo\"",
		"id=\"modal-corrigir-major\"",
		"id=\"modal-corrigir-forcar\"",
		"id=\"modal-btn-plano\"",
		"id=\"modal-btn-aplicar\"",
		"id=\"modal-btn-corrigir-html\"",
		"id=\"modal-corrigir-status\"",
		"abrirModalCorrecao",
		"fecharModalCorrecao",
		"Procurar pasta",
		"id=\"btn-procurar-caminho\"",
		"id=\"btn-procurar-corrigir\"",
		"id=\"btn-procurar-modal-corrigir\"",
		"id=\"modal-seletor\"",
		"id=\"modal-seletor-fechar\"",
		"id=\"fs-unidades\"",
		"id=\"fs-arvore\"",
		"id=\"fs-caminho-manual\"",
		"id=\"fs-ir\"",
		"id=\"fs-filtro\"",
		"id=\"fs-ocultas\"",
		"id=\"fs-atualizar\"",
		"id=\"fs-niveis\"",
		"id=\"fs-selecionado\"",
		"id=\"fs-cancelar\"",
		"id=\"fs-confirmar\"",
		"Selecionar pasta",
		"Mostrar ocultas",
		"/api/fs/unidades",
		"/api/fs/listar",
		"fsAbrirPara",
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

func criarProjetoNPMEm(t *testing.T, dir string, pacotes map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	packages := map[string]any{"": map[string]string{"name": "projeto-teste"}}
	for nome, versao := range pacotes {
		packages["node_modules/"+nome] = map[string]string{"version": versao}
	}
	dados, err := json.Marshal(map[string]any{
		"name":            "projeto-teste",
		"lockfileVersion": 3,
		"packages":        packages,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), dados, 0o600); err != nil {
		t.Fatal(err)
	}
}

func aguardarVarredura(t *testing.T, h http.Handler, id string) estadoVarredura {
	t.Helper()
	prazo := time.Now().Add(5 * time.Second)
	for {
		rec := requisitar(h, http.MethodGet, "/api/varrer/"+id, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/varrer/%s status = %d; corpo = %s", id, rec.Code, rec.Body.String())
		}
		var estado estadoVarredura
		if err := json.Unmarshal(rec.Body.Bytes(), &estado); err != nil {
			t.Fatalf("JSON de estado invalido: %v; corpo = %s", err, rec.Body.String())
		}
		if estado.Status == statusConcluido || estado.Status == statusErro {
			return estado
		}
		if time.Now().After(prazo) {
			t.Fatalf("varredura %s nao terminou a tempo: %+v", id, estado)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func iniciarVarreduraTeste(t *testing.T, h http.Handler, caminho string) string {
	t.Helper()
	rec := requisitar(h, http.MethodPost, "/api/varrer", corpoJSONCaminho(t, caminho))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/varrer status = %d, esperado 202; corpo = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID   string `json:"id"`
		Raiz string `json:"raiz"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}
	if resp.ID == "" {
		t.Fatal("id da varredura vazio")
	}
	return resp.ID
}

func TestVarreduraRecursivaAgrupadaEExportacao(t *testing.T) {
	srvOSV, _ := servidorOSVSimulado(t)
	cliente := osv.NewClient()
	cliente.BaseURL = srvOSV.URL
	cliente.HTTP = srvOSV.Client()
	h := NovoHandler(cliente).Rotas()

	raiz := t.TempDir()
	criarProjetoNPMEm(t, filepath.Join(raiz, "app-a"), map[string]string{"lodash": "4.17.20", "left-pad": "1.3.0"})
	criarProjetoNPMEm(t, filepath.Join(raiz, "app-b"), map[string]string{"left-pad": "1.3.0"})
	if err := os.MkdirAll(filepath.Join(raiz, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raiz, "api", "requirements.txt"), []byte("requests==2.31.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ignorado: nao pode aparecer nos resultados.
	criarProjetoNPMEm(t, filepath.Join(raiz, "node_modules", "ignorado"), map[string]string{"lodash": "4.17.20"})

	id := iniciarVarreduraTeste(t, h, raiz)
	estado := aguardarVarredura(t, h, id)
	if estado.Status != statusConcluido {
		t.Fatalf("status = %q, esperado concluido; erro = %s", estado.Status, estado.Erro)
	}
	if estado.Total != 3 || estado.Analisados != 3 {
		t.Errorf("progresso final = %d/%d, esperado 3/3", estado.Analisados, estado.Total)
	}
	if estado.Resultado == nil {
		t.Fatal("resultado ausente")
	}
	res := estado.Resultado
	if res.Semaforo != relatorio.Amarelo {
		t.Errorf("semaforo geral = %q, esperado amarelo", res.Semaforo)
	}
	if res.Totais.Projetos != 3 || res.Totais.Pacotes != 4 || res.Totais.PacotesVulneraveis != 1 ||
		res.Totais.Vulnerabilidades != 1 || res.Totais.Reparos != 1 {
		t.Errorf("totais inesperados: %+v", res.Totais)
	}
	if res.Totais.ProjetosVerde != 2 || res.Totais.ProjetosAmarelo != 1 {
		t.Errorf("contagem por semaforo inesperada: %+v", res.Totais)
	}
	if len(res.Projetos) != 3 {
		t.Fatalf("esperado 3 projetos, obteve %d", len(res.Projetos))
	}
	porRel := map[string]analise.ProjetoVarredura{}
	for _, p := range res.Projetos {
		porRel[p.Relativo] = p
	}
	for _, rel := range []string{"api", "app-a", "app-b"} {
		if _, ok := porRel[rel]; !ok {
			t.Errorf("projeto %q ausente: %+v", rel, res.Projetos)
		}
	}
	if _, ok := porRel[filepath.ToSlash(filepath.Join("node_modules", "ignorado"))]; ok {
		t.Error("projeto em node_modules nao deveria ser descoberto")
	}
	if p := porRel["app-a"]; p.Semaforo != relatorio.Amarelo || p.TotalPacotes != 2 || p.TotalVulnerabilidades != 1 || p.TotalReparos != 1 {
		t.Errorf("projeto app-a inesperado: %+v", p)
	}
	if p := porRel["app-b"]; p.Semaforo != relatorio.Verde || p.TotalPacotes != 1 {
		t.Errorf("projeto app-b inesperado: %+v", p)
	}
	if p := porRel["api"]; p.Semaforo != relatorio.Verde || p.TotalPacotes != 1 || len(p.Ecossistemas) != 1 || p.Ecossistemas[0] != "pypi" {
		t.Errorf("projeto api inesperado: %+v", p)
	}
	// A modal de correcao por projeto depende do caminho absoluto no payload.
	for rel, p := range porRel {
		if strings.TrimSpace(p.Caminho) == "" || !filepath.IsAbs(p.Caminho) {
			t.Errorf("projeto %q deveria expor caminho absoluto, obteve %q", rel, p.Caminho)
		}
	}

	// Exportacao JSON como download.
	recJSON := requisitar(h, http.MethodGet, "/api/varrer/"+id+"/json", "")
	if recJSON.Code != http.StatusOK {
		t.Fatalf("export JSON status = %d; corpo = %s", recJSON.Code, recJSON.Body.String())
	}
	if ct := recJSON.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type JSON = %q", ct)
	}
	if cd := recJSON.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "vigia-relatorio.json") {
		t.Errorf("Content-Disposition JSON = %q", cd)
	}
	var exportado analise.Varredura
	if err := json.Unmarshal(recJSON.Body.Bytes(), &exportado); err != nil {
		t.Fatalf("JSON exportado invalido: %v", err)
	}
	if exportado.Raiz != res.Raiz || exportado.Totais.Projetos != 3 || exportado.Semaforo != relatorio.Amarelo {
		t.Errorf("JSON exportado inesperado: %+v", exportado)
	}

	// Exportacao HTML standalone imprimivel.
	recHTML := requisitar(h, http.MethodGet, "/api/varrer/"+id+"/html", "")
	if recHTML.Code != http.StatusOK {
		t.Fatalf("export HTML status = %d; corpo = %s", recHTML.Code, recHTML.Body.String())
	}
	if ct := recHTML.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type HTML = %q", ct)
	}
	if cd := recHTML.Header().Get("Content-Disposition"); !strings.Contains(cd, "inline") {
		t.Errorf("Content-Disposition HTML = %q", cd)
	}
	pagina := recHTML.Body.String()
	for _, trecho := range []string{
		"<!DOCTYPE html>",
		"Sentinela de Pacotes",
		"@media print",
		"window.print()",
		"app-a",
		"app-b",
		"api",
		"4.17.21",
		"npm install lodash@4.17.21",
	} {
		if !strings.Contains(pagina, trecho) {
			t.Errorf("HTML exportado nao contem %q", trecho)
		}
	}
	if strings.Contains(pagina, "<link") || strings.Contains(pagina, "http://") || strings.Contains(pagina, "https://") {
		t.Error("HTML exportado deveria ser standalone, sem recursos externos")
	}

	// IDs invalidos.
	if rec := requisitar(h, http.MethodGet, "/api/varrer/nao-existe", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET varredura inexistente status = %d, esperado 404", rec.Code)
	}
	if rec := requisitar(h, http.MethodGet, "/api/varrer/nao-existe/json", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET json inexistente status = %d, esperado 404", rec.Code)
	}
	if rec := requisitar(h, http.MethodGet, "/api/varrer/nao-existe/html", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET html inexistente status = %d, esperado 404", rec.Code)
	}
}

func TestVarreduraRecursivaEntradasInvalidas(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	dir := t.TempDir()
	arquivo := filepath.Join(dir, "arquivo.txt")
	if err := os.WriteFile(arquivo, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		nome  string
		corpo string
	}{
		{"corpo vazio", ""},
		{"json invalido", "{"},
		{"caminho vazio", `{"caminho":"  "}`},
		{"caminho inexistente", corpoJSONCaminho(t, filepath.Join(dir, "nao-existe"))},
		{"caminho arquivo", corpoJSONCaminho(t, arquivo)},
	} {
		t.Run(c.nome, func(t *testing.T) {
			rec := requisitar(h, http.MethodPost, "/api/varrer", c.corpo)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, esperado 400; corpo = %s", rec.Code, rec.Body.String())
			}
			var resp respostaErro
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("JSON de erro invalido: %v", err)
			}
			if resp.Erro == "" {
				t.Error("mensagem de erro vazia")
			}
		})
	}
}

func TestVarreduraRecursivaReportaProgressoEPendencia(t *testing.T) {
	h := NovoHandler(nil)
	chegouPrimeiro := make(chan struct{})
	chegouSegundo := make(chan struct{})
	liberarPrimeiro := make(chan struct{})
	liberarSegundo := make(chan struct{})

	h.scanRaiz = func(raiz string, progresso func(analise.Progresso)) (*analise.Varredura, error) {
		progresso(analise.Progresso{Fase: analise.FaseDescoberta, Total: 2})
		progresso(analise.Progresso{Fase: analise.FaseAnalise, Total: 2, Analisados: 0, Atual: "projeto-A"})
		close(chegouPrimeiro)
		<-liberarPrimeiro
		progresso(analise.Progresso{Fase: analise.FaseAnalise, Total: 2, Analisados: 1, Atual: "projeto-B"})
		close(chegouSegundo)
		<-liberarSegundo
		progresso(analise.Progresso{Fase: analise.FaseConcluida, Total: 2, Analisados: 2})
		return &analise.Varredura{
			Raiz:     raiz,
			Semaforo: relatorio.Verde,
			Totais:   analise.Totais{Projetos: 2, ProjetosVerde: 2},
			Projetos: []analise.ProjetoVarredura{
				{Nome: "projeto-A", Relativo: "projeto-A", Semaforo: relatorio.Verde, Pacotes: []relatorio.PacoteResumo{}},
				{Nome: "projeto-B", Relativo: "projeto-B", Semaforo: relatorio.Verde, Pacotes: []relatorio.PacoteResumo{}},
			},
		}, nil
	}
	rotas := h.Rotas()
	id := iniciarVarreduraTeste(t, rotas, t.TempDir())

	esperarCanal := func(ch <-chan struct{}, nome string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout aguardando %s", nome)
		}
	}
	esperarCanal(chegouPrimeiro, "primeiro progresso")

	rec := requisitar(rotas, http.MethodGet, "/api/varrer/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var estado estadoVarredura
	if err := json.Unmarshal(rec.Body.Bytes(), &estado); err != nil {
		t.Fatal(err)
	}
	if estado.Status != statusAnalisando || estado.Total != 2 || estado.Analisados != 0 || estado.Atual != "projeto-A" {
		t.Errorf("estado intermediario 1 inesperado: %+v", estado)
	}
	if estado.Resultado != nil {
		t.Error("resultado nao deveria estar disponivel durante a varredura")
	}
	for _, alvo := range []string{"/json", "/html"} {
		recExp := requisitar(rotas, http.MethodGet, "/api/varrer/"+id+alvo, "")
		if recExp.Code != http.StatusConflict {
			t.Errorf("export %s durante varredura status = %d, esperado 409", alvo, recExp.Code)
		}
		var resp respostaErro
		if err := json.Unmarshal(recExp.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(resp.Erro, "andamento") {
			t.Errorf("erro = %q, esperado mencionar andamento", resp.Erro)
		}
	}

	close(liberarPrimeiro)
	esperarCanal(chegouSegundo, "segundo progresso")

	rec2 := requisitar(rotas, http.MethodGet, "/api/varrer/"+id, "")
	var estado2 estadoVarredura
	if err := json.Unmarshal(rec2.Body.Bytes(), &estado2); err != nil {
		t.Fatal(err)
	}
	if estado2.Status != statusAnalisando || estado2.Analisados != 1 || estado2.Atual != "projeto-B" {
		t.Errorf("estado intermediario 2 inesperado: %+v", estado2)
	}

	close(liberarSegundo)
	final := aguardarVarredura(t, rotas, id)
	if final.Status != statusConcluido || final.Total != 2 || final.Analisados != 2 || final.Resultado == nil {
		t.Errorf("estado final inesperado: %+v", final)
	}
}

func TestVarreduraRecursivaErroNoScanner(t *testing.T) {
	h := NovoHandler(nil)
	h.scanRaiz = func(raiz string, progresso func(analise.Progresso)) (*analise.Varredura, error) {
		return nil, os.ErrPermission
	}
	rotas := h.Rotas()
	id := iniciarVarreduraTeste(t, rotas, t.TempDir())
	estado := aguardarVarredura(t, rotas, id)
	if estado.Status != statusErro || !strings.Contains(estado.Erro, "permission") {
		t.Errorf("estado de erro inesperado: %+v", estado)
	}
	if rec := requisitar(rotas, http.MethodGet, "/api/varrer/"+id+"/json", ""); rec.Code != http.StatusConflict {
		t.Errorf("export apos erro status = %d, esperado 409", rec.Code)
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

func bodyJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func aguardarCorrecao(t *testing.T, h http.Handler, id string) estadoCorrigir {
	t.Helper()
	prazo := time.Now().Add(5 * time.Second)
	for {
		rec := requisitar(h, http.MethodGet, "/api/corrigir/"+id, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/corrigir/%s status = %d; corpo = %s", id, rec.Code, rec.Body.String())
		}
		var estado estadoCorrigir
		if err := json.Unmarshal(rec.Body.Bytes(), &estado); err != nil {
			t.Fatalf("JSON de estado invalido: %v; corpo = %s", err, rec.Body.String())
		}
		if estado.Status == statusConcluido || estado.Status == statusErro {
			return estado
		}
		if time.Now().After(prazo) {
			t.Fatalf("correcao %s nao terminou a tempo: %+v", id, estado)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCorrigirPlanoDryRun(t *testing.T) {
	srvOSV, _ := servidorOSVSimulado(t)
	cliente := osv.NewClient()
	cliente.BaseURL = srvOSV.URL
	cliente.HTTP = srvOSV.Client()
	h := NovoHandler(cliente).Rotas()

	dir := criarProjetoNPM(t, map[string]string{
		"lodash":   "4.17.20",
		"left-pad": "1.3.0",
	})

	rec := requisitar(h, http.MethodPost, "/api/corrigir/plano", bodyJSON(map[string]any{
		"projeto":       dir,
		"recursivo":     false,
		"incluir_major": false,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200; corpo = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}

	var resp respostaPlano
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}
	if len(resp.Projetos) != 1 {
		t.Fatalf("esperado 1 projeto, obteve %d: %+v", len(resp.Projetos), resp)
	}
	p := resp.Projetos[0]
	if p.Erro != "" {
		t.Fatalf("erro inesperado no projeto: %s", p.Erro)
	}
	if len(p.Plano) != 1 {
		t.Fatalf("esperado 1 acao no plano, obteve %d: %+v", len(p.Plano), p.Plano)
	}
	a := p.Plano[0]
	if a.Nome != "lodash" || a.De != "4.17.20" || a.Para != "4.17.21" {
		t.Errorf("acao inesperada: %+v", a)
	}
	if a.Decisao != "aplicavel" {
		t.Errorf("decisao = %q, esperado aplicavel", a.Decisao)
	}
	if a.Bin != "npm" && a.Bin != "npm.cmd" {
		t.Errorf("bin = %q, esperado npm/npm.cmd", a.Bin)
	}
}

func TestCorrigirAplicarJobEHTML(t *testing.T) {
	srvOSV, _ := servidorOSVSimulado(t)
	cliente := osv.NewClient()
	cliente.BaseURL = srvOSV.URL
	cliente.HTTP = srvOSV.Client()
	h := NovoHandler(cliente)

	// Fake executor: nao executa nada real, nao muta repo.
	var chamadas []string
	h.execCorrigir = func(ctx context.Context, dir, bin string, args ...string) (string, string, error) {
		_ = ctx
		chamadas = append(chamadas, bin+" "+strings.Join(args, " "))
		if bin == "git" && len(args) > 0 && args[0] == "rev-parse" {
			return dir + "\n", "", nil
		}
		if bin == "git" && len(args) > 0 && args[0] == "status" {
			return "", "", nil
		}
		return "ok", "", nil
	}

	rotas := h.Rotas()
	dir := criarProjetoNPM(t, map[string]string{
		"lodash":   "4.17.20",
		"left-pad": "1.3.0",
	})

	// inicia job async
	rec := requisitar(rotas, http.MethodPost, "/api/corrigir/aplicar", bodyJSON(map[string]any{
		"projeto":       dir,
		"recursivo":     false,
		"incluir_major": false,
		"forcar":        false,
	}))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/corrigir/aplicar status = %d, esperado 202; corpo = %s", rec.Code, rec.Body.String())
	}
	var inicio struct {
		ID      string `json:"id"`
		Projeto string `json:"projeto"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inicio); err != nil {
		t.Fatalf("JSON invalido: %v; corpo = %s", err, rec.Body.String())
	}
	if inicio.ID == "" {
		t.Fatal("id vazio")
	}

	estado := aguardarCorrecao(t, rotas, inicio.ID)
	if estado.Status != statusConcluido {
		t.Fatalf("status = %q, esperado concluido; erro = %s", estado.Status, estado.Erro)
	}
	if estado.Resultado == nil {
		t.Fatal("resultado ausente")
	}
	if len(estado.Resultado.Projetos) != 1 {
		t.Fatalf("esperado 1 projeto no resultado, obteve %d", len(estado.Resultado.Projetos))
	}
	pr := estado.Resultado.Projetos[0]
	if pr.VulnsAntes != 1 {
		t.Errorf("VulnsAntes = %d, esperado 1", pr.VulnsAntes)
	}
	// Deve ter ao menos 1 acao aplicada (npm install lodash@4.17.21)
	achouAplicado := false
	for _, r := range pr.Resultados {
		if r.Status == "aplicado" && r.Acao.Nome == "lodash" {
			achouAplicado = true
		}
	}
	if !achouAplicado {
		t.Errorf("esperava acao aplicada para lodash; resultados=%+v", pr.Resultados)
	}
	// executor fake foi chamado (git rev-parse, git status, npm install ...)
	if len(chamadas) == 0 {
		t.Error("executor fake nao foi chamado")
	}

	// HTML
	recHTML := requisitar(rotas, http.MethodGet, "/api/corrigir/"+inicio.ID+"/html", "")
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET /api/corrigir/{id}/html status = %d; corpo = %s", recHTML.Code, recHTML.Body.String())
	}
	if ct := recHTML.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type HTML = %q", ct)
	}
	pagina := recHTML.Body.String()
	for _, trecho := range []string{"Sentinela de Pacotes", "lodash", "aplicado"} {
		if !strings.Contains(pagina, trecho) {
			t.Errorf("HTML nao contem %q", trecho)
		}
	}

	// ID inexistente
	if rec404 := requisitar(rotas, http.MethodGet, "/api/corrigir/nao-existe", ""); rec404.Code != http.StatusNotFound {
		t.Errorf("GET corrigir inexistente status = %d, esperado 404", rec404.Code)
	}
}

func TestCorrigirPlanoEntradaInvalida(t *testing.T) {
	h := NovoHandler(nil).Rotas()
	rec := requisitar(h, http.MethodPost, "/api/corrigir/plano", `{"projeto":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, esperado 400; corpo = %s", rec.Code, rec.Body.String())
	}
}

