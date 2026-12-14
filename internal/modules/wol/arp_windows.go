//go:build windows

package wol

import (
	"encoding/binary"
	"net"
	"unsafe"
)

var procGetIpNetTable = iphlpapi.NewProc("GetIpNetTable")

const (
	errInsufficientBuffer = 122
	// MIB_IPNETROW.dwType：3 = 动态，4 = 静态；2 = 无效（已过期）不要。
	ipNetTypeDynamic = 3
	ipNetTypeStatic  = 4
	// mibIPNetRowSize 一行 MIB_IPNETROW 的大小：Index(4) PhysAddrLen(4) PhysAddr[8] Addr(4) Type(4)。
	mibIPNetRowSize = 24
)

// lookupARP 按 MAC 查本机 ARP 表（GetIpNetTable），查不到返回 ""。
func lookupARP(mac string) string {
	hw, err := parseMAC(mac)
	if err != nil || procGetIpNetTable.Find() != nil {
		return ""
	}
	var size uint32
	r, _, _ := procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != errInsufficientBuffer || size == 0 || size > 4<<20 {
		return ""
	}
	buf := make([]byte, size)
	r, _, _ = procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 || len(buf) < 4 {
		return ""
	}
	return parseIPNetTable(buf, hw)
}

// parseIPNetTable 解析 MIB_IPNETTABLE（dwNumEntries 之后紧跟若干行）。单独成函数便于对照结构体布局。
func parseIPNetTable(buf []byte, hw []byte) string {
	n := int(binary.LittleEndian.Uint32(buf[0:4]))
	for i := 0; i < n; i++ {
		off := 4 + i*mibIPNetRowSize
		if off+mibIPNetRowSize > len(buf) {
			break
		}
		row := buf[off : off+mibIPNetRowSize]
		physLen := int(binary.LittleEndian.Uint32(row[4:8]))
		typ := binary.LittleEndian.Uint32(row[20:24])
		if physLen != len(hw) || (typ != ipNetTypeDynamic && typ != ipNetTypeStatic) {
			continue
		}
		match := true
		for j := range hw {
			if row[8+j] != hw[j] {
				match = false
				break
			}
		}
		if match {
			return net.IP(row[16:20]).String()
		}
	}
	return ""
}
