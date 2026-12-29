//go:build windows

package web

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	procGetVolumeInfoW   = kernel32.NewProc("GetVolumeInformationW")
	procGetDiskFreeExW   = kernel32.NewProc("GetDiskFreeSpaceExW")
)

func listarUnidadesSistema() []unidadeInfo {
	bitmask, _, _ := procGetLogicalDrives.Call()
	if bitmask == 0 {
		return []unidadeInfo{{Caminho: `C:\`, Nome: `C:\`}}
	}
	unidades := make([]unidadeInfo, 0, 8)
	for i := 0; i < 26; i++ {
		if bitmask&(1<<uint(i)) == 0 {
			continue
		}
		letra := string(rune('A' + i))
		raiz := letra + `:\`
		// Verifica acessibilidade; unidade nao pronta ainda entra com fallback.
		if _, err := os.Stat(raiz); err != nil {
			unidades = append(unidades, unidadeInfo{Caminho: raiz, Nome: raiz})
			continue
		}
		unidades = append(unidades, unidadeInfo{
			Caminho:     raiz,
			Nome:        raiz,
			Rotulo:      rotuloVolume(raiz),
			LivresBytes: bytesLivres(raiz),
		})
	}
	if len(unidades) == 0 {
		return []unidadeInfo{{Caminho: `C:\`, Nome: `C:\`}}
	}
	return unidades
}

func rotuloVolume(raiz string) string {
	raizPtr, err := syscall.UTF16PtrFromString(raiz)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 261)
	ret, _, _ := procGetVolumeInfoW.Call(
		uintptr(unsafe.Pointer(raizPtr)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0, 0, 0, 0, 0,
	)
	if ret == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func bytesLivres(raiz string) uint64 {
	raizPtr, err := syscall.UTF16PtrFromString(raiz)
	if err != nil {
		return 0
	}
	var livre uint64
	ret, _, _ := procGetDiskFreeExW.Call(
		uintptr(unsafe.Pointer(raizPtr)),
		uintptr(unsafe.Pointer(&livre)),
		0,
		0,
	)
	if ret == 0 {
		return 0
	}
	return livre
}

func pastaOcultaSistema(nome string) bool {
	upper := strings.ToUpper(nome)
	return upper == "$RECYCLE.BIN" || upper == "SYSTEM VOLUME INFORMATION"
}
