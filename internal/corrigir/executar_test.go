package corrigir

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type chamadaExec struct {
	Dir  string
	Bin  string
	Args []string
}

type fakeExecutor struct {
	chamadas []chamadaExec
	// handler decide a resposta por chamada. Se nil, retorna vazio/sucesso.
	handler func(c chamadaExec) (string, string, error)
}

func (f *fakeExecutor) Exec(ctx context.Context, dir, bin string, args ...string) (string, string, error) {
	c := chamadaExec{Dir: dir, Bin: bin, Args: append([]string(nil), args...)}
	f.chamadas = append(f.chamadas, c)
	if f.handler != nil {
		return f.handler(c)
	}
	return "", "", nil
}

func (f *fakeExecutor) temComando(bin string, argsPrefix ...string) bool {
	for _, c := range f.chamadas {
		if c.Bin != bin {
			continue
		}
		if len(c.Args) < len(argsPrefix) {
			continue
		}
		ok := true
		for i := range argsPrefix {
			if c.Args[i] != argsPrefix[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func gitLimpoFake() func(chamadaExec) (string, string, error) {
	return func(c chamadaExec) (string, string, error) {
		if c.Bin != "git" {
			return "", "", nil
		}
		if len(c.Args) >= 2 && c.Args[0] == "rev-parse" && c.Args[1] == "--show-toplevel" {
			return c.Dir + "\n", "", nil
		}
		if len(c.Args) >= 2 && c.Args[0] == "status" && c.Args[1] == "--porcelain" {
			return "", "", nil
		}
		return "", "", nil
	}
}

func TestExecutarBloqueiaSemRepoGit(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: func(c chamadaExec) (string, string, error) {
		if c.Bin == "git" && len(c.Args) > 0 && c.Args[0] == "rev-parse" {
			return "", "fatal: not a git repository", errors.New("exit status 128")
		}
		return "", "", nil
	}}

	plano := []Acao{{
		ProjetoDir:  dir,
		Ecossistema: "npm",
		Nome:        "lodash",
		De:          "4.17.20",
		Para:        "4.17.21",
		Mudanca:     "patch",
		Bin:         "npm",
		Args:        []string{"install", "lodash@4.17.21"},
		Decisao:     DecisaoAplicavel,
	}}

	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec})
	if err == nil {
		t.Fatalf("esperava erro de bloqueio, got nil")
	}
	if !strings.Contains(err.Error(), "bloqueado") || !strings.Contains(err.Error(), "repositorio git") {
		t.Fatalf("erro inesperado: %v", err)
	}
	if len(res.Acoes) != 1 || res.Acoes[0].Status != StatusBloqueado {
		t.Fatalf("resultado inesperado: %+v", res)
	}
	// Nenhum comando npm deve ter sido executado.
	for _, c := range fake.chamadas {
		if c.Bin != "git" {
			t.Fatalf("comando nao-git executado apesar do bloqueio: %+v", c)
		}
	}
}

func TestExecutarBloqueiaGitSujoSemForcar(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: func(c chamadaExec) (string, string, error) {
		if c.Bin == "git" && len(c.Args) > 0 && c.Args[0] == "rev-parse" {
			return dir + "\n", "", nil
		}
		if c.Bin == "git" && len(c.Args) > 0 && c.Args[0] == "status" {
			return " M arquivo.txt\n", "", nil
		}
		return "", "", nil
	}}

	plano := []Acao{{
		ProjetoDir: dir, Ecossistema: "npm", Nome: "lodash", De: "4.17.20", Para: "4.17.21",
		Mudanca: "patch", Bin: "npm", Args: []string{"install", "lodash@4.17.21"}, Decisao: DecisaoAplicavel,
	}}

	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec})
	if err == nil {
		t.Fatalf("esperava erro de bloqueio por arvore suja")
	}
	if !strings.Contains(err.Error(), "suja") {
		t.Fatalf("erro inesperado: %v", err)
	}
	if res.Acoes[0].Status != StatusBloqueado {
		t.Fatalf("status=%s", res.Acoes[0].Status)
	}
	if fake.temComando("npm") {
		t.Fatalf("npm nao deveria ter sido chamado")
	}
}

func TestExecutarGitSujoComForcarPermite(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: func(c chamadaExec) (string, string, error) {
		if c.Bin == "git" && len(c.Args) > 0 && c.Args[0] == "rev-parse" {
			return dir + "\n", "", nil
		}
		if c.Bin == "git" && len(c.Args) > 0 && c.Args[0] == "status" {
			return " M arquivo.txt\n", "", nil
		}
		if c.Bin == "npm" {
			return "ok", "", nil
		}
		return "", "", nil
	}}

	plano := []Acao{{
		ProjetoDir: dir, Ecossistema: "npm", Nome: "lodash", De: "4.17.20", Para: "4.17.21",
		Mudanca: "patch", Bin: "npm", Args: []string{"install", "lodash@4.17.21"}, Decisao: DecisaoAplicavel,
	}}

	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec, Forcar: true})
	if err != nil {
		t.Fatalf("nao esperava erro com Forcar: %v", err)
	}
	if len(res.Acoes) != 1 || res.Acoes[0].Status != StatusAplicado {
		t.Fatalf("resultado inesperado: %+v", res)
	}
	if !fake.temComando("npm", "install", "lodash@4.17.21") {
		t.Fatalf("npm nao foi chamado: %+v", fake.chamadas)
	}
}

func TestExecutarFalhaEmUmPacoteNaoImpedeDemais(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: func(c chamadaExec) (string, string, error) {
		if c.Bin == "git" {
			return gitLimpoFake()(c)
		}
		if c.Bin == "npm" {
			for _, a := range c.Args {
				if a == "ruim@1.0.1" {
					return "", "boom", errors.New("exit status 1")
				}
			}
			return "ok", "", nil
		}
		return "", "", nil
	}}

	plano := []Acao{
		{ProjetoDir: dir, Ecossistema: "npm", Nome: "ruim", De: "1.0.0", Para: "1.0.1", Mudanca: "patch", Bin: "npm", Args: []string{"install", "ruim@1.0.1"}, Decisao: DecisaoAplicavel},
		{ProjetoDir: dir, Ecossistema: "npm", Nome: "bom", De: "2.0.0", Para: "2.0.1", Mudanca: "patch", Bin: "npm", Args: []string{"install", "bom@2.0.1"}, Decisao: DecisaoAplicavel},
	}

	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec})
	if err != nil {
		t.Fatalf("nao esperava erro global: %v", err)
	}
	if len(res.Acoes) != 2 {
		t.Fatalf("esperava 2 acoes, got %d", len(res.Acoes))
	}
	if res.Acoes[0].Status != StatusErro {
		t.Fatalf("primeira deveria falhar: %+v", res.Acoes[0])
	}
	if !strings.Contains(res.Acoes[0].Stderr, "boom") {
		t.Fatalf("stderr nao capturado: %+v", res.Acoes[0])
	}
	if res.Acoes[1].Status != StatusAplicado {
		t.Fatalf("segunda deveria aplicar: %+v", res.Acoes[1])
	}
	if !fake.temComando("npm", "install", "bom@2.0.1") {
		t.Fatalf("segunda acao nao executada: %+v", fake.chamadas)
	}
}

func TestExecutarPyPIReescreveLinhaSimplesMantendoComentarios(t *testing.T) {
	dir := t.TempDir()
	// cria repo fake git
	fake := &fakeExecutor{handler: gitLimpoFake()}

	req := "# deps\nrequests==2.31.0  # pinned\nflask>=2.0\n\n# fim\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o644); err != nil {
		t.Fatal(err)
	}

	plano := []Acao{{
		ProjetoDir: dir, Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0",
		Mudanca: "minor", Bin: "pip", Args: []string{"install", "requests==2.32.0"}, Decisao: DecisaoAplicavel,
	}}

	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec, Forcar: false})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if res.Acoes[0].Status != StatusAplicado {
		t.Fatalf("status=%s msg=%s", res.Acoes[0].Status, res.Acoes[0].Mensagem)
	}

	got, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
	if err != nil {
		t.Fatal(err)
	}
	esperado := "# deps\nrequests==2.32.0  # pinned\nflask>=2.0\n\n# fim\n"
	if string(got) != esperado {
		t.Fatalf("conteudo inesperado:\n--- got ---\n%s\n--- want ---\n%s", string(got), esperado)
	}

	// Nao deve ter chamado pip.
	for _, c := range fake.chamadas {
		if c.Bin != "git" {
			t.Fatalf("comando inesperado (pip nao deve rodar): %+v", c)
		}
	}
}

func TestExecutarPyPICasoComplexoNaoSuportado(t *testing.T) {
	casos := []struct {
		nome     string
		conteudo string
		acao     Acao
	}{
		{
			nome:     "range",
			conteudo: "requests>=2.31.0,<3.0\n",
			acao:     Acao{Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0", Decisao: DecisaoAplicavel},
		},
		{
			nome:     "extras",
			conteudo: "requests[security]==2.31.0\n",
			acao:     Acao{Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0", Decisao: DecisaoAplicavel},
		},
		{
			nome:     "marcador",
			conteudo: "requests==2.31.0; python_version>'3.7'\n",
			acao:     Acao{Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0", Decisao: DecisaoAplicavel},
		},
		{
			nome:     "nao-pinada",
			conteudo: "requests\n",
			acao:     Acao{Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0", Decisao: DecisaoAplicavel},
		},
		{
			nome:     "versao-diferente",
			conteudo: "requests==2.30.0\n",
			acao:     Acao{Ecossistema: "pypi", Nome: "requests", De: "2.31.0", Para: "2.32.0", Decisao: DecisaoAplicavel},
		},
	}

	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			dir := t.TempDir()
			fake := &fakeExecutor{handler: gitLimpoFake()}
			if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.conteudo), 0o644); err != nil {
				t.Fatal(err)
			}
			acao := c.acao
			acao.ProjetoDir = dir
			acao.Bin = "pip"
			acao.Args = []string{"install", "requests==2.32.0"}
			acao.Mudanca = "minor"

			res, err := Executar(context.Background(), []Acao{acao}, OpcoesExec{Executor: fake.Exec})
			if err != nil {
				t.Fatalf("nao esperava erro global: %v", err)
			}
			if res.Acoes[0].Status != StatusNaoSuportado {
				t.Fatalf("status=%s msg=%s", res.Acoes[0].Status, res.Acoes[0].Mensagem)
			}
			got, _ := os.ReadFile(filepath.Join(dir, "requirements.txt"))
			if string(got) != c.conteudo {
				t.Fatalf("arquivo nao deveria mudar:\n%s", string(got))
			}
		})
	}
}

func TestExecutarSemAcoesAplicaveisNaoChamaGit(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{}
	plano := []Acao{
		{ProjetoDir: dir, Ecossistema: "npm", Nome: "a", De: "1.0.0", Para: "2.0.0", Decisao: DecisaoPuladoMajor, Mudanca: "major"},
	}
	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if len(fake.chamadas) != 0 {
		t.Fatalf("nao deveria chamar nada: %+v", fake.chamadas)
	}
	if res.Acoes[0].Status != StatusPulado {
		t.Fatalf("status=%s", res.Acoes[0].Status)
	}
}

func TestExecutarUsaCmdDirEArgsSemShell(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: gitLimpoFake()}
	plano := []Acao{{
		ProjetoDir: dir, Ecossistema: "npm", Nome: "lodash", De: "4.17.20", Para: "4.17.21",
		Mudanca: "patch", Bin: "npm", Args: []string{"install", "--save-exact", "lodash@4.17.21"}, Decisao: DecisaoAplicavel,
	}}

	_, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec})
	if err != nil {
		t.Fatalf("erro: %v", err)
	}

	var cmd chamadaExec
	encontrou := false
	for _, c := range fake.chamadas {
		if c.Bin == "npm" {
			cmd = c
			encontrou = true
			break
		}
	}
	if !encontrou {
		t.Fatalf("npm nao chamado: %+v", fake.chamadas)
	}
	if cmd.Dir != dir {
		t.Fatalf("cmd.Dir=%q, want %q", cmd.Dir, dir)
	}
	// Garante que args foram passados tipados (sem shell concatenado).
	if strings.Join(cmd.Args, " ") != "install --save-exact lodash@4.17.21" {
		t.Fatalf("args=%v", cmd.Args)
	}
}

func TestExecutarTimeoutPorAcao(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeExecutor{handler: func(c chamadaExec) (string, string, error) {
		if c.Bin == "git" {
			return gitLimpoFake()(c)
		}
		return "", "", context.DeadlineExceeded
	}}
	plano := []Acao{{
		ProjetoDir: dir, Ecossistema: "npm", Nome: "lodash", De: "4.17.20", Para: "4.17.21",
		Mudanca: "patch", Bin: "npm", Args: []string{"install", "lodash@4.17.21"}, Decisao: DecisaoAplicavel,
	}}
	res, err := Executar(context.Background(), plano, OpcoesExec{Executor: fake.Exec, TimeoutPorAcao: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("nao esperava erro global: %v", err)
	}
	if res.Acoes[0].Status != StatusErro {
		t.Fatalf("status=%s msg=%s", res.Acoes[0].Status, res.Acoes[0].Mensagem)
	}
	if !strings.Contains(res.Acoes[0].Mensagem, "context deadline exceeded") {
		t.Fatalf("mensagem=%s", res.Acoes[0].Mensagem)
	}
}

func TestTruncarSaida(t *testing.T) {
	curta := "abc"
	if truncar(curta) != curta {
		t.Fatalf("curta alterada")
	}
	longa := strings.Repeat("x", limiteSaida+500)
	got := truncar(longa)
	if !strings.HasSuffix(got, "\n... (saida truncada)") {
		t.Fatalf("sem sufixo de truncamento: %q", got[len(got)-30:])
	}
	if !strings.HasPrefix(got, strings.Repeat("x", limiteSaida)) {
		t.Fatalf("prefixo inesperado")
	}
	if len(got) != limiteSaida+len("\n... (saida truncada)") {
		t.Fatalf("tamanho inesperado: %d", len(got))
	}
}
