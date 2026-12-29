//go:build !windows

package web

func listarUnidadesSistema() []unidadeInfo {
	return []unidadeInfo{{Caminho: "/", Nome: "/", Rotulo: "Raiz", LivresBytes: bytesLivresRaiz()}}
}

func bytesLivresRaiz() uint64 {
	// Fallback portavel: sem dependencia de syscall especifico.
	return 0
}

func pastaOcultaSistema(nome string) bool {
	return false
}
