package corrigir

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	StatusAplicado   = "aplicado"
	StatusPulado     = "pulado"
	StatusErro       = "erro"
	StatusBloqueado  = "bloqueado"
	StatusNaoSuportado = "nao-suportado"
)

const limiteSaida = 8 * 1024

// FuncExecutor executa um comando tipado (sem shell) no diretorio informado.
// Deve retornar stdout/stderr capturados (podem ser parciais em caso de erro).
type FuncExecutor func(ctx context.Context, dir, bin string, args ...string) (stdout, stderr string, err error)

// OpcoesExec controla a execucao do plano.
type OpcoesExec struct {
	Forcar         bool
	TimeoutPorAcao time.Duration
	Executor       FuncExecutor
}

// ResultadoAcao registra o desfecho de uma acao do plano.
type ResultadoAcao struct {
	Acao     Acao   `json:"acao"`
	Status   string `json:"status"`
	Mensagem string `json:"mensagem,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
}

// ResultadoExecucao agrega os desfechos das acoes.
type ResultadoExecucao struct {
	Acoes []ResultadoAcao `json:"acoes"`
}

// Executar aplica as acoes "aplicaveis" do plano. Guarda Git e bloqueada antes
// de qualquer execucao quando houver acao aplicavel. Falha em um pacote nao
// impede os demais.
func Executar(ctx context.Context, plano []Acao, opts OpcoesExec) (ResultadoExecucao, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.TimeoutPorAcao <= 0 {
		opts.TimeoutPorAcao = 2 * time.Minute
	}
	execFn := opts.Executor
	if execFn == nil {
		execFn = executorPadrao
	}

	res := ResultadoExecucao{Acoes: make([]ResultadoAcao, 0, len(plano))}

	aplicaveis := indicesAplicaveis(plano)
	if len(aplicaveis) == 0 {
		for _, a := range plano {
			res.Acoes = append(res.Acoes, ResultadoAcao{
				Acao:     a,
				Status:   StatusPulado,
				Mensagem: "acao nao aplicavel: " + a.Decisao,
			})
		}
		return res, nil
	}

	// Guarda Git: usa o ProjetoDir da primeira acao aplicavel.
	dir := strings.TrimSpace(plano[aplicaveis[0]].ProjetoDir)
	if err := verificarGit(ctx, dir, execFn, opts.TimeoutPorAcao, opts.Forcar); err != nil {
		// Bloqueio global: nenhuma acao e executada.
		for _, a := range plano {
			status := StatusBloqueado
			msg := err.Error()
			if a.Decisao != DecisaoAplicavel {
				status = StatusPulado
				msg = "acao nao aplicavel: " + a.Decisao
			}
			res.Acoes = append(res.Acoes, ResultadoAcao{Acao: a, Status: status, Mensagem: msg})
		}
		return res, err
	}

	for _, a := range plano {
		if a.Decisao != DecisaoAplicavel {
			res.Acoes = append(res.Acoes, ResultadoAcao{
				Acao:     a,
				Status:   StatusPulado,
				Mensagem: "acao nao aplicavel: " + a.Decisao,
			})
			continue
		}

		ra := executarUma(ctx, a, opts, execFn)
		res.Acoes = append(res.Acoes, ra)
	}

	return res, nil
}

func indicesAplicaveis(plano []Acao) []int {
	var idx []int
	for i, a := range plano {
		if a.Decisao == DecisaoAplicavel {
			idx = append(idx, i)
		}
	}
	return idx
}

func verificarGit(ctx context.Context, dir string, execFn FuncExecutor, timeout time.Duration, forcar bool) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("bloqueado: diretorio do projeto vazio")
	}
	ctxTopo, cancelTopo := context.WithTimeout(ctx, timeout)
	defer cancelTopo()
	_, stderr, err := execFn(ctxTopo, dir, "git", "rev-parse", "--show-toplevel")
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("bloqueado: diretorio nao e repositorio git: %s", msg)
	}

	ctxStatus, cancelStatus := context.WithTimeout(ctx, timeout)
	defer cancelStatus()
	stdout, stderr, err := execFn(ctxStatus, dir, "git", "status", "--porcelain")
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("bloqueado: falha ao verificar estado do git: %s", msg)
	}
	if strings.TrimSpace(stdout) != "" && !forcar {
		return errors.New("bloqueado: arvore de trabalho git suja (use Forcar para ignorar)")
	}
	return nil
}

func executarUma(ctx context.Context, a Acao, opts OpcoesExec, execFn FuncExecutor) ResultadoAcao {
	dir := strings.TrimSpace(a.ProjetoDir)
	if dir == "" {
		return ResultadoAcao{Acao: a, Status: StatusErro, Mensagem: "diretorio do projeto vazio"}
	}

	eco := strings.ToLower(strings.TrimSpace(a.Ecossistema))
	switch eco {
	case "pypi", "pip", "python":
		return executarPyPI(a)
	default:
		return executarComando(ctx, a, opts, execFn)
	}
}

func executarComando(ctx context.Context, a Acao, opts OpcoesExec, execFn FuncExecutor) ResultadoAcao {
	if strings.TrimSpace(a.Bin) == "" || len(a.Args) == 0 {
		return ResultadoAcao{Acao: a, Status: StatusNaoSuportado, Mensagem: "comando de atualizacao ausente"}
	}
	ctxAcao, cancel := context.WithTimeout(ctx, opts.TimeoutPorAcao)
	defer cancel()
	stdout, stderr, err := execFn(ctxAcao, a.ProjetoDir, a.Bin, a.Args...)
	r := ResultadoAcao{Acao: a, Stdout: truncar(stdout), Stderr: truncar(stderr)}
	if err != nil {
		r.Status = StatusErro
		r.Mensagem = err.Error()
		return r
	}
	r.Status = StatusAplicado
	r.Mensagem = "comando executado com sucesso"
	return r
}

func executarPyPI(a Acao) ResultadoAcao {
	reqPath := filepath.Join(a.ProjetoDir, "requirements.txt")
	conteudo, err := os.ReadFile(reqPath)
	if err != nil {
		return ResultadoAcao{Acao: a, Status: StatusErro, Mensagem: fmt.Sprintf("falha ao ler requirements.txt: %v", err)}
	}

	novo, alterou, motivo := reescreverRequirementsPinado(string(conteudo), a.Nome, a.De, a.Para)
	if motivo != "" {
		return ResultadoAcao{Acao: a, Status: StatusNaoSuportado, Mensagem: motivo}
	}
	if !alterou {
		return ResultadoAcao{Acao: a, Status: StatusNaoSuportado, Mensagem: "linha pinada correspondente nao encontrada em requirements.txt"}
	}

	if err := os.WriteFile(reqPath, []byte(novo), 0o644); err != nil {
		return ResultadoAcao{Acao: a, Status: StatusErro, Mensagem: fmt.Sprintf("falha ao escrever requirements.txt: %v", err)}
	}
	return ResultadoAcao{Acao: a, Status: StatusAplicado, Mensagem: "requirements.txt atualizado"}
}

// reescreverRequirementsPinado reescreve apenas linhas simples pinadas (nome==versao).
// Mantem comentarios e demais linhas. Retorna motivo nao vazio quando o caso e complexo
// ou invalido para reescrita segura.
func reescreverRequirementsPinado(conteudo, nome, de, para string) (novo string, alterou bool, motivo string) {
	nomeNorm := normalizarNomePython(nome)
	de = strings.TrimSpace(de)
	para = strings.TrimSpace(para)
	if nomeNorm == "" || de == "" || para == "" {
		return "", false, "nome ou versao vazia para reescrita"
	}

	// Detecta se existe alguma linha que referencia o pacote mas nao e pin simples.
	// Se houver qualquer referencia complexa, recusa.
	linhas := strings.SplitAfter(conteudo, "\n")
	// strings.SplitAfter mantem o \n; se o arquivo nao termina com \n, o ultimo nao tem.
	encontrouPinExato := false
	var out strings.Builder

	for _, linhaOriginal := range linhas {
		linhaSemQuebra := strings.TrimRight(linhaOriginal, "\r\n")
		quebra := linhaOriginal[len(linhaSemQuebra):]

		trim := strings.TrimSpace(linhaSemQuebra)
		if trim == "" || strings.HasPrefix(trim, "#") {
			out.WriteString(linhaOriginal)
			continue
		}
		// Remove comentario inline para analise, mas preserva-o na reescrita.
		conteudoParte, comentario := separarComentarioInline(linhaSemQuebra)
		conteudoParteTrim := strings.TrimSpace(conteudoParte)
		if conteudoParteTrim == "" {
			out.WriteString(linhaOriginal)
			continue
		}

		// Ignora linhas de opcoes/ includes (-r, --, etc) e URLs/editable
		if strings.HasPrefix(conteudoParteTrim, "-") || strings.Contains(conteudoParteTrim, "://") {
			out.WriteString(linhaOriginal)
			continue
		}

		nomeLinha, op, versaoLinha, resto, ok := parseRequirementSimples(conteudoParteTrim)
		if !ok {
			// Pode ser uma linha complexa; se referencia o mesmo pacote, recusa.
			if referenciaPacotePython(conteudoParteTrim, nomeNorm) {
				return "", false, fmt.Sprintf("requisito complexo para %s em requirements.txt; reescrita segura nao suportada", nome)
			}
			out.WriteString(linhaOriginal)
			continue
		}

		if normalizarNomePython(nomeLinha) != nomeNorm {
			out.WriteString(linhaOriginal)
			continue
		}

		// Linha do pacote alvo.
		if op != "==" {
			return "", false, fmt.Sprintf("requisito de %s nao e pin simples (==); reescrita segura nao suportada", nome)
		}
		if resto != "" {
			// marcadores, extras, multiplas specs - complexo
			return "", false, fmt.Sprintf("requisito de %s contem marcadores/extras; reescrita segura nao suportada", nome)
		}
		if versaoLinha != de {
			// O pin nao bate com a versao "de" esperada - nao tocar para evitar erro.
			return "", false, fmt.Sprintf("versao pinada de %s (%s) nao corresponde a versao esperada (%s)", nome, versaoLinha, de)
		}

		// Reescreve preservando prefixo/espacos do nome original e comentario inline.
		// Reconstruimos como: <nomeOriginal>==<para><comentario><quebra>
		novoConteudo := nomeLinha + "==" + para
		out.WriteString(novoConteudo)
		if comentario != "" {
			out.WriteString(comentario)
		}
		out.WriteString(quebra)
		encontrouPinExato = true
	}

	if !encontrouPinExato {
		return "", false, ""
	}
	return out.String(), true, ""
}

func separarComentarioInline(linha string) (conteudo, comentario string) {
	// comentario inline em requirements inicia com " #" (espaco + #) ou tab+#
	// Para ser conservador, so separamos quando # e precedido por espaco.
	for i := 0; i < len(linha); i++ {
		if linha[i] == '#' && i > 0 && (linha[i-1] == ' ' || linha[i-1] == '\t') {
			// preserva o espaco separador no comentario para manter formatacao original
			j := i
			for j > 0 && (linha[j-1] == ' ' || linha[j-1] == '\t') {
				j--
			}
			return linha[:j], linha[j:]
		}
	}
	// # no inicio ja foi tratado antes.
	return linha, ""
}

// parseRequirementSimples aceita apenas "nome==versao" sem extras/marcadores.
// Retorna ok=false para formatos complexos.
func parseRequirementSimples(s string) (nome, op, versao, resto string, ok bool) {
	// Rejeita marcadores e extras
	if strings.ContainsAny(s, ";[]!<>~") {
		// pode conter !=, <=, >=, ~=, <, >, ;, [, ]
		// mas permitimos '==' especificamente; verificamos abaixo.
		// Se tiver qualquer um desses chars, so e ok se for exatamente um '==' e nada mais.
	}
	// Bloqueia caracteres que indicam complexidade.
	if strings.Contains(s, ";") || strings.Contains(s, "[") || strings.Contains(s, "]") {
		return "", "", "", "", false
	}
	// Nao aceita multiplas specs separadas por virgula
	if strings.Contains(s, ",") {
		return "", "", "", "", false
	}
	// Encontra operador == (o unico aceito)
	idx := strings.Index(s, "==")
	if idx <= 0 {
		return "", "", "", "", false
	}
	// Garante que nao e ===, !==, <=, >=, ~=, !=
	if idx > 0 {
		antes := s[idx-1]
		if antes == '!' || antes == '<' || antes == '>' || antes == '~' || antes == '=' {
			return "", "", "", "", false
		}
	}
	depois := s[idx+2:]
	if strings.HasPrefix(depois, "=") {
		return "", "", "", "", false
	}
	// Verifica se ha outro operador relacional na string
	for _, opStr := range []string{"!=", "<=", ">=", "~=", "<", ">"} {
		if strings.Contains(s, opStr) {
			return "", "", "", "", false
		}
	}

	nome = strings.TrimSpace(s[:idx])
	restoTotal := strings.TrimSpace(depois)
	if nome == "" || restoTotal == "" {
		return "", "", "", "", false
	}
	// Nome deve ser token simples (sem espacos)
	if strings.ContainsAny(nome, " \t") {
		return "", "", "", "", false
	}
	// Versao: pega o primeiro token
	campos := strings.Fields(restoTotal)
	versao = campos[0]
	if len(campos) > 1 {
		// tem algo depois da versao (marcador sem ; seria estranho, mas por seguranca)
		resto = strings.Join(campos[1:], " ")
		return nome, "==", versao, resto, true
	}
	// Versao nao pode conter operadores
	if strings.ContainsAny(versao, "=<>!~,;[]") {
		return "", "", "", "", false
	}
	return nome, "==", versao, "", true
}

func referenciaPacotePython(linha, nomeNorm string) bool {
	// Heuristica conservadora: extrai prefixo de identificador e compara normalizado.
	// Se nao conseguir extrair, faz contains no normalizado.
	ident := extrairIdentificadorPacote(linha)
	if ident != "" {
		return normalizarNomePython(ident) == nomeNorm
	}
	// fallback: se a linha normalizada contem o nome normalizado como token
	low := strings.ToLower(linha)
	return strings.Contains(low, strings.ToLower(nomeNorm))
}

func extrairIdentificadorPacote(s string) string {
	s = strings.TrimSpace(s)
	// pula -e, --option etc ja filtrados acima
	// pega ate encontrar um char de operador/marcador/espaco
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			break
		}
	}
	return b.String()
}

func normalizarNomePython(nome string) string {
	// PEP 503: lowercase e colapsa [-_.]+ em '-'
	s := strings.ToLower(strings.TrimSpace(nome))
	var b strings.Builder
	ultimoHifen := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '_' || c == '.' {
			if !ultimoHifen && b.Len() > 0 {
				b.WriteByte('-')
				ultimoHifen = true
			}
			continue
		}
		b.WriteByte(c)
		ultimoHifen = false
	}
	return strings.Trim(b.String(), "-")
}

func truncar(s string) string {
	if len(s) <= limiteSaida {
		return s
	}
	return s[:limiteSaida] + "\n... (saida truncada)"
}

func executorPadrao(ctx context.Context, dir, bin string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}
