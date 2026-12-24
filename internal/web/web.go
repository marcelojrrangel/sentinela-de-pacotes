// Package web expoe o painel local do Vigia Supply Chain.
// O servidor escuta exclusivamente em 127.0.0.1:8770 e reutiliza o nucleo de
// analise para projetos unicos e para a varredura recursiva de uma pasta raiz.
package web

import (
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
	"github.com/marcelojrrangel/vigia-supply-chain/internal/exportacao"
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

	mu        sync.Mutex
	trabalhos map[string]*trabalho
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
		page:      paginaHTML,
		trabalhos: make(map[string]*trabalho),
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
