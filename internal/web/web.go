// Package web expoe o painel local do Vigia Supply Chain.
// O servidor escuta exclusivamente em 127.0.0.1:8770 e reutiliza o nucleo de analise.
package web

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/analise"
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
)

// Scanner produz o resultado da analise para um caminho de projeto.
type Scanner func(projeto string) (*analise.Resultado, error)

// Handler atende a pagina unica e a API de varredura.
type Handler struct {
	scan Scanner
	page []byte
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
		page: paginaHTML,
	}
}

// Rotas monta o mux HTTP com as rotas do painel.
func (h *Handler) Rotas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.servirPagina)
	mux.HandleFunc("POST /api/analise", h.analisar)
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

type requisicaoAnalise struct {
	Caminho string `json:"caminho"`
}

type respostaErro struct {
	Erro string `json:"erro"`
}

func (h *Handler) analisar(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	r.Body = http.MaxBytesReader(w, r.Body, maxCorpoBytes)
	defer r.Body.Close()

	var req requisicaoAnalise
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			responderErro(w, http.StatusBadRequest, `corpo vazio: envie JSON com o campo "caminho"`)
			return
		}
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("JSON invalido: %v", err))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		responderErro(w, http.StatusBadRequest, "JSON invalido: envie apenas um objeto")
		return
	}

	caminho := strings.TrimSpace(req.Caminho)
	if caminho == "" {
		responderErro(w, http.StatusBadRequest, "informe o caminho do projeto")
		return
	}

	info, err := os.Stat(caminho)
	switch {
	case os.IsNotExist(err):
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("caminho nao encontrado: %s", caminho))
		return
	case err != nil:
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("nao foi possivel acessar o caminho: %v", err))
		return
	case !info.IsDir():
		responderErro(w, http.StatusBadRequest, fmt.Sprintf("o caminho informado nao e um diretorio: %s", caminho))
		return
	}

	if abs, err := filepath.Abs(caminho); err == nil {
		caminho = abs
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
