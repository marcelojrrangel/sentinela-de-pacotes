// Package web expoe o painel local do Sentinela de Pacotes.
// O servidor escuta exclusivamente em 127.0.0.1:8770 e reutiliza o nucleo de
// analise para projetos unicos e para a varredura recursiva de uma pasta raiz.
package web

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/corrigir"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/exportacao"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/osv"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
)

// EnderecoPadrao e o unico endereco em que o painel e servido.
const EnderecoPadrao = "127.0.0.1:8770"

//go:embed index.html
var paginaHTML []byte

const (
	maxCorpoBytes   = 1 << 20
	contentTypeJSON = "application/json; charset=utf-8"

	statusDescobrindo = "descobrindo"
	statusAnalisando  = "analisando"
	statusConcluido   = "concluido"
	statusErro        = "erro"
)

// Scanner produz o resultado da analise para um caminho de projeto.
type Scanner func(projeto string) (*analise.Resultado, error)

// ScannerRaiz produz o resultado agrupado de uma varredura recursiva.
type ScannerRaiz func(raiz string, progresso func(analise.Progresso)) (*analise.Varredura, error)

type trabalho struct {
	id         string
	raiz       string
	status     string
	total      int
	analisados int
	atual      string
	erro       string
	resultado  *analise.Varredura
}

type estadoVarredura struct {
	ID         string             `json:"id"`
	Raiz       string             `json:"raiz"`
	Status     string             `json:"status"`
	Total      int                `json:"total"`
	Analisados int                `json:"analisados"`
	Atual      string             `json:"atual,omitempty"`
	Erro       string             `json:"erro,omitempty"`
	Resultado  *analise.Varredura `json:"resultado,omitempty"`
}

// Handler atende a pagina unica e a API de varredura.
type Handler struct {
	scan     Scanner
	scanRaiz ScannerRaiz
	page     []byte
	cliente  *osv.Cliente
	// execCorrigir permite injetar executor nos testes (sem mutar repos reais).
	execCorrigir corrigir.FuncExecutor

	mu                sync.Mutex
	trabalhos         map[string]*trabalho
	corrigirTrabalhos map[string]*corrigirTrabalho
}

// NovoHandler cria o handler usando o cliente OSV informado (nil usa o padrao).
func NovoHandler(cliente *osv.Cliente) *Handler {
	if cliente == nil {
		cliente = osv.NewClient()
	}
	return &Handler{
		scan: func(projeto string) (*analise.Resultado, error) {
			return analise.Analisar(projeto, cliente)
		},
		scanRaiz: func(raiz string, progresso func(analise.Progresso)) (*analise.Varredura, error) {
			return analise.AnalisarRaiz(raiz, cliente, progresso)
		},
		page:              paginaHTML,
		cliente:           cliente,
		trabalhos:         make(map[string]*trabalho),
		corrigirTrabalhos: make(map[string]*corrigirTrabalho),
	}
}

// Rotas monta o mux HTTP com as rotas do painel.
func (h *Handler) Rotas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.servirPagina)
	mux.HandleFunc("POST /api/analise", h.analisar)
	mux.HandleFunc("POST /api/varrer", h.iniciarVarredura)
	mux.HandleFunc("GET /api/varrer/{id}", h.consultarVarredura)
	mux.HandleFunc("GET /api/varrer/{id}/json", h.exportarJSON)
	mux.HandleFunc("GET /api/varrer/{id}/html", h.exportarHTML)
	mux.HandleFunc("POST /api/corrigir/plano", h.corrigirPlano)
	mux.HandleFunc("POST /api/corrigir/aplicar", h.iniciarCorrecao)
	mux.HandleFunc("GET /api/corrigir/{id}", h.consultarCorrecao)
	mux.HandleFunc("GET /api/corrigir/{id}/html", h.exportarCorrecaoHTML)
	mux.HandleFunc("GET /api/fs/unidades", h.listarUnidades)
	mux.HandleFunc("GET /api/fs/listar", h.listarPastas)
	return cabecalhosSeguranca(mux)
}

// NovoServidor cria o servidor HTTP restrito a 127.0.0.1:8770.
func NovoServidor(cliente *osv.Cliente) *http.Server {
	return &http.Server{
		Addr:              EnderecoPadrao,
		Handler:           NovoHandler(cliente).Rotas(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func cabecalhosSeguranca(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) servirPagina(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(h.page)
}

type requisicaoCaminho struct {
	Caminho string `json:"caminho"`
}

type respostaErro struct {
	Erro string `json:"erro"`
}

// validarRequisicaoCaminho decodifica o corpo JSON com {"caminho": "..."},
// valida que existe e e um diretorio, e retorna o caminho absoluto. Em erro,
// ja responde com 400 e retorna false.
func validarRequisicaoCaminho(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCorpoBytes)
	defer r.Body.Close()

	var req requisicaoCaminho
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			responderErro(w, http.StatusBadRequest, `corpo vazio: envie JSON com o campo "caminho"`)
			return "", false
		}
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("JSON invalido: %v", err))
		return "", false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		responderErro(w, http.StatusBadRequest, "JSON invalido: envie apenas um objeto")
		return "", false
	}

	caminho := strings.TrimSpace(req.Caminho)
	if caminho == "" {
		responderErro(w, http.StatusBadRequest, "informe o caminho do projeto")
		return "", false
	}

	info, err := os.Stat(caminho)
	switch {
	case os.IsNotExist(err):
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("caminho nao encontrado: %s", caminho))
		return "", false
	case err != nil:
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("nao foi possivel acessar o caminho: %v", err))
		return "", false
	case !info.IsDir():
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("o caminho informado nao e um diretorio: %s", caminho))
		return "", false
	}

	if abs, err := filepath.Abs(caminho); err == nil {
		caminho = abs
	}
	return caminho, true
}

func (h *Handler) analisar(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	caminho, ok := validarRequisicaoCaminho(w, r)
	if !ok {
		return
	}

	res, err := h.scan(caminho)
	if err != nil {
		responderErro(w, http.StatusBadGateway, fmt.Sprintf("erro ao analisar o projeto: %v", err))
		return
	}
	if res == nil || res.Relatorio == nil {
		responderErro(w, http.StatusBadGateway, "erro ao analisar o projeto: relatorio vazio")
		return
	}

	resposta := struct {
		*relatorio.Relatorio
		Avisos []string `json:"avisos,omitempty"`
	}{
		Relatorio: res.Relatorio,
		Avisos:    res.Avisos,
	}
	escreverJSON(w, http.StatusOK, resposta)
}

func (h *Handler) iniciarVarredura(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	caminho, ok := validarRequisicaoCaminho(w, r)
	if !ok {
		return
	}

	id, err := gerarID()
	if err != nil {
		responderErro(w, http.StatusInternalServerError, "nao foi possivel iniciar a varredura")
		return
	}

	t := &trabalho{id: id, raiz: caminho, status: statusDescobrindo}

	h.mu.Lock()
	if h.trabalhos == nil {
		h.trabalhos = make(map[string]*trabalho)
	}
	for chave, antigo := range h.trabalhos {
		if antigo.status == statusConcluido || antigo.status == statusErro {
			delete(h.trabalhos, chave)
		}
	}
	h.trabalhos[id] = t
	h.mu.Unlock()

	go h.executarTrabalho(t)

	escreverJSON(w, http.StatusAccepted, map[string]string{
		"id":   id,
		"raiz": caminho,
	})
}

func (h *Handler) executarTrabalho(t *trabalho) {
	resultado, err := h.scanRaiz(t.raiz, func(p analise.Progresso) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if t.status == statusConcluido || t.status == statusErro {
			return
		}
		switch p.Fase {
		case analise.FaseDescoberta:
			t.status = statusAnalisando
			t.total = p.Total
			t.atual = ""
		case analise.FaseAnalise:
			t.status = statusAnalisando
			t.total = p.Total
			t.analisados = p.Analisados
			t.atual = p.Atual
		case analise.FaseConcluida:
			t.total = p.Total
			t.analisados = p.Analisados
			t.atual = ""
		}
	})

	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		t.status = statusErro
		t.erro = err.Error()
		t.atual = ""
		return
	}
	if resultado == nil {
		t.status = statusErro
		t.erro = "resultado vazio"
		t.atual = ""
		return
	}
	t.resultado = resultado
	t.status = statusConcluido
	t.atual = ""
	t.total = len(resultado.Projetos)
	t.analisados = len(resultado.Projetos)
}

func (h *Handler) instantaneo(id string) (estadoVarredura, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.trabalhos[id]
	if !ok || t == nil {
		return estadoVarredura{}, false
	}
	estado := estadoVarredura{
		ID:         t.id,
		Raiz:       t.raiz,
		Status:     t.status,
		Total:      t.total,
		Analisados: t.analisados,
		Atual:      t.atual,
		Erro:       t.erro,
	}
	if t.status == statusConcluido {
		estado.Resultado = t.resultado
	}
	return estado, true
}

func (h *Handler) consultarVarredura(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	estado, ok := h.instantaneo(r.PathValue("id"))
	if !ok {
		responderErro(w, http.StatusNotFound, "varredura nao encontrada")
		return
	}
	escreverJSON(w, http.StatusOK, estado)
}

func (h *Handler) exportarJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	estado, ok := h.instantaneo(r.PathValue("id"))
	if !ok {
		responderErro(w, http.StatusNotFound, "varredura nao encontrada")
		return
	}
	if !varreduraPronta(w, estado) {
		return
	}
	dados, err := exportacao.JSON(estado.Resultado)
	if err != nil {
		responderErro(w, http.StatusInternalServerError, fmt.Sprintf("erro ao gerar JSON: %v", err))
		return
	}
	w.Header().Set("Content-Type", contentTypeJSON)
	w.Header().Set("Content-Disposition", `attachment; filename="vigia-relatorio.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(dados, '\n'))
}

func (h *Handler) exportarHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	estado, ok := h.instantaneo(r.PathValue("id"))
	if !ok {
		responderErro(w, http.StatusNotFound, "varredura nao encontrada")
		return
	}
	if !varreduraPronta(w, estado) {
		return
	}
	pagina, err := exportacao.HTML(estado.Resultado)
	if err != nil {
		responderErro(w, http.StatusInternalServerError, fmt.Sprintf("erro ao gerar HTML: %v", err))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="vigia-relatorio.html"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, pagina)
}

func varreduraPronta(w http.ResponseWriter, estado estadoVarredura) bool {
	switch estado.Status {
	case statusConcluido:
		if estado.Resultado == nil {
			responderErro(w, http.StatusConflict, "varredura concluida sem resultado")
			return false
		}
		return true
	case statusErro:
		responderErro(w, http.StatusConflict, fmt.Sprintf("varredura falhou: %s", estado.Erro))
		return false
	default:
		responderErro(w, http.StatusConflict, "varredura ainda em andamento")
		return false
	}
}

// ---------- Corrigir (plano + aplicar) ----------

type requisicaoCorrigir struct {
	Projeto      string `json:"projeto"`
	Recursivo    bool   `json:"recursivo"`
	IncluirMajor bool   `json:"incluir_major"`
	Forcar       bool   `json:"forcar"`
}

type planoProjeto struct {
	Nome    string          `json:"nome"`
	Caminho string          `json:"caminho"`
	Plano   []corrigir.Acao `json:"plano"`
	Erro    string          `json:"erro,omitempty"`
}

type respostaPlano struct {
	Projetos []planoProjeto `json:"projetos"`
}

type corrigirTrabalho struct {
	id         string
	projeto    string
	recursivo  bool
	incluirMajor bool
	forcar     bool
	status     string
	total      int
	analisados int
	atual      string
	erro       string
	resultado  *corrigir.RelatorioCorrecao
}

type estadoCorrigir struct {
	ID         string                     `json:"id"`
	Projeto    string                     `json:"projeto"`
	Recursivo  bool                       `json:"recursivo"`
	Status     string                     `json:"status"`
	Total      int                        `json:"total"`
	Analisados int                        `json:"analisados"`
	Atual      string                     `json:"atual,omitempty"`
	Erro       string                     `json:"erro,omitempty"`
	Resultado  *corrigir.RelatorioCorrecao `json:"resultado,omitempty"`
}

func validarRequisicaoCorrigir(w http.ResponseWriter, r *http.Request) (requisicaoCorrigir, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCorpoBytes)
	defer r.Body.Close()

	var req requisicaoCorrigir
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			responderErro(w, http.StatusBadRequest, `corpo vazio: envie JSON com o campo "projeto"`)
			return req, false
		}
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("JSON invalido: %v", err))
		return req, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		responderErro(w, http.StatusBadRequest, "JSON invalido: envie apenas um objeto")
		return req, false
	}

	req.Projeto = strings.TrimSpace(req.Projeto)
	if req.Projeto == "" {
		responderErro(w, http.StatusBadRequest, "informe o caminho do projeto")
		return req, false
	}

	info, err := os.Stat(req.Projeto)
	switch {
	case os.IsNotExist(err):
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("caminho nao encontrado: %s", req.Projeto))
		return req, false
	case err != nil:
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("nao foi possivel acessar o caminho: %v", err))
		return req, false
	case !info.IsDir():
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("o caminho informado nao e um diretorio: %s", req.Projeto))
		return req, false
	}
	if abs, err := filepath.Abs(req.Projeto); err == nil {
		req.Projeto = abs
	}
	return req, true
}

func relatorioDeProjetoVarredura(p analise.ProjetoVarredura) *relatorio.Relatorio {
	pacotes := append([]relatorio.PacoteResumo(nil), p.Pacotes...)
	return &relatorio.Relatorio{
		Projeto:    p.Caminho,
		Semaforo:   p.Semaforo,
		Pacotes:    pacotes,
		TotalVulns: p.TotalVulnerabilidades,
	}
}

func (h *Handler) planejarProjeto(caminho string, incluirMajor bool) planoProjeto {
	nome := filepath.Base(caminho)
	pp := planoProjeto{Nome: nome, Caminho: caminho, Plano: []corrigir.Acao{}}

	inv, err := inventario.Ler(caminho)
	if err != nil {
		pp.Erro = "erro ao ler inventario: " + err.Error()
		return pp
	}
	resultado, err := analise.Analisar(caminho, h.cliente)
	if err != nil {
		pp.Erro = "erro ao analisar projeto: " + err.Error()
		return pp
	}
	if resultado == nil || resultado.Relatorio == nil {
		pp.Erro = "erro ao analisar projeto: relatorio vazio"
		return pp
	}
	pp.Plano = corrigir.Plano(resultado.Relatorio, inv, corrigir.Opcoes{IncluirMajor: incluirMajor})
	if pp.Plano == nil {
		pp.Plano = []corrigir.Acao{}
	}
	return pp
}

func (h *Handler) corrigirPlano(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	req, ok := validarRequisicaoCorrigir(w, r)
	if !ok {
		return
	}

	var projetos []planoProjeto
	if req.Recursivo {
		varredura, err := analise.AnalisarRaiz(req.Projeto, h.cliente, nil)
		if err != nil {
			responderErro(w, http.StatusBadGateway, fmt.Sprintf("erro ao varrer recursivamente: %v", err))
			return
		}
		projetos = make([]planoProjeto, 0, len(varredura.Projetos))
		for _, p := range varredura.Projetos {
			pp := planoProjeto{Nome: p.Nome, Caminho: p.Caminho, Plano: []corrigir.Acao{}}
			if p.Erro != "" {
				pp.Erro = "analise inicial falhou: " + p.Erro
				projetos = append(projetos, pp)
				continue
			}
			inv, err := inventario.Ler(p.Caminho)
			if err != nil {
				pp.Erro = "erro ao ler inventario: " + err.Error()
				projetos = append(projetos, pp)
				continue
			}
			relAntes := relatorioDeProjetoVarredura(p)
			pp.Plano = corrigir.Plano(relAntes, inv, corrigir.Opcoes{IncluirMajor: req.IncluirMajor})
			if pp.Plano == nil {
				pp.Plano = []corrigir.Acao{}
			}
			projetos = append(projetos, pp)
		}
	} else {
		projetos = []planoProjeto{h.planejarProjeto(req.Projeto, req.IncluirMajor)}
	}

	escreverJSON(w, http.StatusOK, respostaPlano{Projetos: projetos})
}

func (h *Handler) iniciarCorrecao(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	req, ok := validarRequisicaoCorrigir(w, r)
	if !ok {
		return
	}

	id, err := gerarID()
	if err != nil {
		responderErro(w, http.StatusInternalServerError, "nao foi possivel iniciar a correcao")
		return
	}

	t := &corrigirTrabalho{
		id:           id,
		projeto:      req.Projeto,
		recursivo:    req.Recursivo,
		incluirMajor: req.IncluirMajor,
		forcar:       req.Forcar,
		status:       statusDescobrindo,
	}

	h.mu.Lock()
	if h.corrigirTrabalhos == nil {
		h.corrigirTrabalhos = make(map[string]*corrigirTrabalho)
	}
	for chave, antigo := range h.corrigirTrabalhos {
		if antigo.status == statusConcluido || antigo.status == statusErro {
			delete(h.corrigirTrabalhos, chave)
		}
	}
	h.corrigirTrabalhos[id] = t
	h.mu.Unlock()

	go h.executarCorrecao(t)

	escreverJSON(w, http.StatusAccepted, map[string]string{"id": id, "projeto": req.Projeto})
}

func (h *Handler) executarCorrecao(t *corrigirTrabalho) {
	relCorrecao := &corrigir.RelatorioCorrecao{Titulo: "Sentinela de Pacotes - Relatorio de Correcao"}
	if t.recursivo {
		relCorrecao.Titulo = "Sentinela de Pacotes - Relatorio de Correcao (recursivo)"
	}

	var projetos []analise.ProjetoVarredura
	if t.recursivo {
		varredura, err := analise.AnalisarRaiz(t.projeto, h.cliente, func(p analise.Progresso) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if t.status == statusConcluido || t.status == statusErro {
				return
			}
			switch p.Fase {
			case analise.FaseDescoberta:
				t.status = statusAnalisando
				t.total = p.Total
				t.atual = ""
			case analise.FaseAnalise:
				t.status = statusAnalisando
				t.total = p.Total
				t.analisados = p.Analisados
				t.atual = p.Atual
			case analise.FaseConcluida:
				t.total = p.Total
				t.analisados = p.Analisados
				t.atual = ""
			}
		})
		if err != nil {
			h.mu.Lock()
			t.status = statusErro
			t.erro = err.Error()
			t.atual = ""
			h.mu.Unlock()
			return
		}
		projetos = varredura.Projetos
	} else {
		h.mu.Lock()
		t.status = statusAnalisando
		t.total = 1
		t.analisados = 0
		t.atual = t.projeto
		h.mu.Unlock()

		res, err := analise.Analisar(t.projeto, h.cliente)
		if err != nil {
			h.mu.Lock()
			t.status = statusErro
			t.erro = err.Error()
			t.atual = ""
			h.mu.Unlock()
			return
		}
		projetos = []analise.ProjetoVarredura{projetoVarreduraDeResultado(t.projeto, res)}
	}

	h.mu.Lock()
	t.status = statusAnalisando
	t.total = len(projetos)
	t.analisados = 0
	if len(projetos) > 0 {
		t.atual = projetos[0].Caminho
	}
	h.mu.Unlock()

	for i, p := range projetos {
		h.mu.Lock()
		t.atual = p.Caminho
		t.analisados = i
		h.mu.Unlock()

		pc := h.corrigirUmProjeto(p, t.incluirMajor, t.forcar)
		relCorrecao.Projetos = append(relCorrecao.Projetos, pc)
	}

	h.mu.Lock()
	t.resultado = relCorrecao
	t.status = statusConcluido
	t.total = len(projetos)
	t.analisados = len(projetos)
	t.atual = ""
	h.mu.Unlock()
}

func projetoVarreduraDeResultado(caminho string, res *analise.Resultado) analise.ProjetoVarredura {
	nome := filepath.Base(caminho)
	p := analise.ProjetoVarredura{Nome: nome, Caminho: caminho, Relativo: ".", Pacotes: []relatorio.PacoteResumo{}}
	if res == nil || res.Relatorio == nil {
		p.Semaforo = relatorio.Semaforo("erro")
		p.Erro = "relatorio vazio"
		return p
	}
	p.Semaforo = res.Semaforo
	p.Pacotes = append([]relatorio.PacoteResumo(nil), res.Pacotes...)
	p.TotalPacotes = len(res.Pacotes)
	p.TotalVulnerabilidades = res.TotalVulns
	for _, pkg := range res.Pacotes {
		if len(pkg.Vulnerabilidades) > 0 {
			p.TotalPacotesVulneraveis++
			if strings.TrimSpace(pkg.VersaoSeguraSugerida) != "" {
				p.TotalReparos++
			}
		}
	}
	p.Avisos = res.Avisos
	return p
}

func (h *Handler) corrigirUmProjeto(p analise.ProjetoVarredura, incluirMajor, forcar bool) corrigir.ProjetoCorrecao {
	if p.Erro != "" {
		return corrigir.ProjetoCorrecao{
			Nome:                     p.Nome,
			Caminho:                  p.Caminho,
			SemaforoAntes:            p.Semaforo,
			VulnsAntes:               p.TotalVulnerabilidades,
			PacotesVulneraveisAntes:  p.TotalPacotesVulneraveis,
			Erro:                     "analise inicial falhou: " + p.Erro,
		}
	}

	relAntes := relatorioDeProjetoVarredura(p)
	inv, err := inventario.Ler(p.Caminho)
	if err != nil {
		return corrigir.ProjetoCorrecao{
			Nome:                     p.Nome,
			Caminho:                  p.Caminho,
			SemaforoAntes:            p.Semaforo,
			VulnsAntes:               p.TotalVulnerabilidades,
			PacotesVulneraveisAntes:  p.TotalPacotesVulneraveis,
			Erro:                     "erro ao ler inventario: " + err.Error(),
		}
	}

	plano := corrigir.Plano(relAntes, inv, corrigir.Opcoes{IncluirMajor: incluirMajor})
	resExec, errExec := corrigir.Executar(context.Background(), plano, corrigir.OpcoesExec{Forcar: forcar, Executor: h.execCorrigir})
	if errExec != nil {
		// bloqueio global (ex: git sujo): mantem antes=depois, registra erro
		comp := corrigir.Comparar(relAntes, relAntes, resExec.Acoes)
		pc := corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp)
		pc.Erro = errExec.Error()
		return pc
	}

	depoisRes, err := analise.Analisar(p.Caminho, h.cliente)
	if err != nil {
		comp := corrigir.Comparar(relAntes, nil, resExec.Acoes)
		pc := corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp)
		pc.Erro = "erro ao reanalisar apos correcao: " + err.Error()
		return pc
	}

	comp := corrigir.Comparar(relAntes, depoisRes.Relatorio, resExec.Acoes)
	return corrigir.ProjetoCorrecaoDeComparativo(p.Nome, p.Caminho, comp)
}

func (h *Handler) instantaneoCorrecao(id string) (estadoCorrigir, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.corrigirTrabalhos[id]
	if !ok || t == nil {
		return estadoCorrigir{}, false
	}
	estado := estadoCorrigir{
		ID:         t.id,
		Projeto:    t.projeto,
		Recursivo:  t.recursivo,
		Status:     t.status,
		Total:      t.total,
		Analisados: t.analisados,
		Atual:      t.atual,
		Erro:       t.erro,
	}
	if t.status == statusConcluido {
		estado.Resultado = t.resultado
	}
	return estado, true
}

func (h *Handler) consultarCorrecao(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	estado, ok := h.instantaneoCorrecao(r.PathValue("id"))
	if !ok {
		responderErro(w, http.StatusNotFound, "correcao nao encontrada")
		return
	}
	escreverJSON(w, http.StatusOK, estado)
}

func (h *Handler) exportarCorrecaoHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	estado, ok := h.instantaneoCorrecao(r.PathValue("id"))
	if !ok {
		responderErro(w, http.StatusNotFound, "correcao nao encontrada")
		return
	}
	switch estado.Status {
	case statusConcluido:
		if estado.Resultado == nil {
			responderErro(w, http.StatusConflict, "correcao concluida sem resultado")
			return
		}
	case statusErro:
		responderErro(w, http.StatusConflict, fmt.Sprintf("correcao falhou: %s", estado.Erro))
		return
	default:
		responderErro(w, http.StatusConflict, "correcao ainda em andamento")
		return
	}

	pagina, err := corrigir.GerarHTML(*estado.Resultado)
	if err != nil {
		responderErro(w, http.StatusInternalServerError, fmt.Sprintf("erro ao gerar HTML: %v", err))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="vigia-correcao.html"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, pagina)
}

func gerarID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func responderErro(w http.ResponseWriter, status int, mensagem string) {
	escreverJSON(w, status, respostaErro{Erro: mensagem})
}

func escreverJSON(w http.ResponseWriter, status int, corpo any) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(corpo)
}
