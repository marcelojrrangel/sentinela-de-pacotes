package corrigir

import (
	"regexp"
	"strings"

	"github.com/marcelojrrangel/vigia-supply-chain/internal/inventario"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/relatorio"
	"github.com/marcelojrrangel/vigia-supply-chain/internal/versao"
)

// Acao descreve uma correcao sugerida (dry-run) para um pacote vulneravel.
type Acao struct {
	ProjetoDir  string   `json:"projeto_dir"`
	Ecossistema string   `json:"ecossistema"`
	Nome        string   `json:"nome"`
	De          string   `json:"de"`
	Para        string   `json:"para"`
	Mudanca     string   `json:"mudanca"`
	Bin         string   `json:"bin,omitempty"`
	Args        []string `json:"args,omitempty"`
	Decisao     string   `json:"decisao"`
	Motivo      string   `json:"motivo,omitempty"`
}

// Opcoes controla o comportamento do planejamento de correcoes.
type Opcoes struct {
	IncluirMajor bool
}

const (
	DecisaoAplicavel    = "aplicavel"
	DecisaoPuladoMajor  = "pulado-major"
	DecisaoNaoSuportado = "nao-suportado"
)

var seguroRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-/@]*$`)

// Plano gera o plano de correcoes (dry-run, sem execucao) a partir do relatorio
// e do inventario. So entram pacotes com VersaoSeguraSugerida.
func Plano(rel *relatorio.Relatorio, inv *inventario.Inventario, opts Opcoes) []Acao {
	if rel == nil {
		return []Acao{}
	}
	projetoDir := strings.TrimSpace(rel.Projeto)
	if inv != nil && strings.TrimSpace(inv.Projeto) != "" {
		projetoDir = strings.TrimSpace(inv.Projeto)
	}

	diretos := indiceDiretos(inv)

	plano := make([]Acao, 0)
	for _, p := range rel.Pacotes {
		paraRaw := p.VersaoSeguraSugerida
		deRaw := p.Versao
		nomeRaw := p.Nome
		para := strings.TrimSpace(paraRaw)
		if para == "" {
			continue
		}
		de := strings.TrimSpace(deRaw)
		nome := strings.TrimSpace(nomeRaw)
		eco := strings.TrimSpace(p.Ecossistema)
		mudanca := versao.ClassificarMudanca(eco, de, para)

		acao := Acao{
			ProjetoDir:  projetoDir,
			Ecossistema: eco,
			Nome:        nome,
			De:          de,
			Para:        para,
			Mudanca:     mudanca,
		}

		if motivo := motivoInvalido(nomeRaw, deRaw, paraRaw); motivo != "" {
			acao.Decisao = DecisaoNaoSuportado
			acao.Motivo = motivo
			plano = append(plano, acao)
			continue
		}

		if transitivoOuForaManifestoDireto(eco, nome, de, diretos) {
			acao.Decisao = DecisaoNaoSuportado
			acao.Motivo = "pacote transitivo ou fora de manifesto direto; atualizacao direta nao suportada"
			plano = append(plano, acao)
			continue
		}

		bin, args, ok := relatorio.ComandoTipado(eco, nome, para)
		if !ok {
			acao.Decisao = DecisaoNaoSuportado
			acao.Motivo = "ecossistema sem comando de atualizacao suportado"
			plano = append(plano, acao)
			continue
		}
		acao.Bin = bin
		acao.Args = append([]string(nil), args...)

		if mudanca == versao.MudancaMajor || mudanca == versao.MudancaDesconhecida {
			if !opts.IncluirMajor {
				acao.Decisao = DecisaoPuladoMajor
				acao.Motivo = "mudanca " + mudanca + " exige confirmacao explicita (--incluir-major)"
				plano = append(plano, acao)
				continue
			}
		}

		acao.Decisao = DecisaoAplicavel
		plano = append(plano, acao)
	}
	return plano
}

func motivoInvalido(nome, de, para string) string {
	if !seguro(nome) {
		return "nome de pacote invalido para execucao segura"
	}
	if !seguro(de) {
		return "versao atual invalida para execucao segura"
	}
	if !seguro(para) {
		return "versao alvo invalida para execucao segura"
	}
	return ""
}

func seguro(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return seguroRe.MatchString(s)
}

func indiceDiretos(inv *inventario.Inventario) map[string]map[string]bool {
	// mapa[ecossistemaLower][nomeLower|versao] = direto
	out := make(map[string]map[string]bool)
	if inv == nil {
		return out
	}
	adicionar := func(eco string, p inventario.Pacote) {
		eco = strings.ToLower(strings.TrimSpace(eco))
		if out[eco] == nil {
			out[eco] = make(map[string]bool)
		}
		chave := strings.ToLower(strings.TrimSpace(p.Nome)) + "|" + strings.TrimSpace(p.Versao)
		direto := strings.EqualFold(strings.TrimSpace(p.Tipo), "Direct")
		// Se ja marcado direto, mantem; senao registra o valor visto.
		if direto || !out[eco][chave] {
			out[eco][chave] = direto
		}
		// Tambem registra por nome apenas para casos onde versao difere no relatorio?
		// Nao: usamos nome+versao para precisao.
	}
	for _, p := range inv.NPM {
		adicionar("npm", p)
	}
	for _, p := range inv.Python {
		// pypi no relatorio, Origem "pypi" no inventario
		adicionar("pypi", p)
		adicionar("pip", p)
		adicionar("python", p)
	}
	for _, p := range inv.NuGet {
		adicionar("nuget", p)
		adicionar("dotnet", p)
	}
	return out
}

func transitivoOuForaManifestoDireto(eco, nome, versao string, diretos map[string]map[string]bool) bool {
	ecoLower := strings.ToLower(strings.TrimSpace(eco))
	switch ecoLower {
	case "nuget", "dotnet":
		// regra explicita: NuGet Transitive/fora de manifesto direto -> nao-suportado
		porEco := diretos[ecoLower]
		if porEco == nil {
			return true
		}
		chave := strings.ToLower(strings.TrimSpace(nome)) + "|" + strings.TrimSpace(versao)
		direto, existe := porEco[chave]
		if !existe {
			// fora do manifesto direto conhecido
			return true
		}
		return !direto
	default:
		// Para npm/pypi nao ha o mesmo conceito de "fora de manifesto direto" no inventario atual.
		// npm lock lista transitive tambem, mas o comando npm install @ver e aplicavel.
		// Mantemos conservador apenas para NuGet conforme especificado.
		return false
	}
}
