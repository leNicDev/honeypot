package shell

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"slices"
	"strings"
)

// Programs that attackers upload are never run. Most are bots that go to the
// background without a word, which spawn imitates. But some only print a
// line, to find out whether the host really runs programs: small ones whose
// output can be told from the file print it here as well.

const (
	maxDynamicProgram = 64 << 10
	maxStaticProgram  = 16 << 10
)

var (
	printing = []string{"puts", "printf", "__printf_chk", "putchar", "write", "fwrite", "perror", "fputs"}
	// Whoever calls one of these does more than print.
	busy = []string{"socket", "connect", "bind", "listen", "fork", "vfork", "clone", "daemon", "execve", "execv", "execvp", "execl", "execlp", "system", "popen", "open", "open64", "openat",
		"fopen", "fopen64", "pthread_create", "scanf", "fgets", "read", "recv", "ptrace", "sleep", "usleep", "kill", "getaddrinfo", "dlopen", "mmap", "opendir", "uname", "getuid", "gethostname", "time", "syscall"}
	printable = regexp.MustCompile(`^[\t\n\r\x1b -~\x80-\xff]+$`)
)

// programOutput returns what a program prints, if it does nothing else.
func programOutput(data []byte) (string, bool) {
	if len(data) < 64 || data[5] != 1 || len(data) > maxDynamicProgram {
		return "", false
	}
	names := map[string]bool{}
	for word := range bytes.SplitSeq(data, []byte{0}) {
		if len(word) < 20 {
			names[string(word)] = true
		}
	}
	imports := func(list []string) bool {
		return slices.ContainsFunc(list, func(name string) bool { return names[name] })
	}
	if bytes.Contains(data[:min(len(data), 4096)], []byte("/ld-")) {
		if !imports(printing) || imports(busy) {
			return "", false
		}
		return constantText(section(data, ".rodata"), names)
	}

	// A static one this small makes system calls itself. Two are enough to
	// print and exit.
	calls := bytes.Count(data, []byte{0x0f, 0x05}) + bytes.Count(data, []byte{0xcd, 0x80})
	if len(data) > maxStaticProgram || calls == 0 || calls > 2 {
		return "", false
	}
	found := ""
	for word := range bytes.SplitSeq(data, []byte{0}) {
		end := bytes.IndexByte(word, '\n')
		if end < 0 {
			continue
		}
		start := end
		for start > 0 && word[start-1] >= ' ' && word[start-1] < 127 {
			start--
		}
		if end-start < 2 {
			continue
		}
		if found != "" {
			return "", false
		}
		found = string(word[start : end+1])
	}
	return found, found != ""
}

// constantText returns the strings that a program prints, from its constants.
func constantText(constants []byte, names map[string]bool) (string, bool) {
	constants = bytes.TrimPrefix(constants, []byte("\x01\x00\x02\x00")) // _IO_stdin_used, from GCC
	var out strings.Builder
	for word := range strings.SplitSeq(string(constants), "\x00") {
		if word == "" {
			continue
		}
		if !printable.MatchString(word) || strings.Contains(strings.ReplaceAll(word, "%%", ""), "%") {
			return "", false // values that only running it would tell
		}
		out.WriteString(strings.ReplaceAll(word, "%%", "%"))
		if names["puts"] && !strings.HasSuffix(word, "\n") {
			out.WriteByte('\n')
		}
	}
	return out.String(), out.Len() > 0
}

// section returns the contents of a section of an ELF file, or nil. The file
// comes from an attacker: nothing in it can be relied on.
func section(data []byte, name string) []byte {
	order := binary.LittleEndian
	wide := data[4] == 2
	var table uint64
	var size, count, namesAt uint16
	if wide {
		table, size, count, namesAt = order.Uint64(data[40:]), order.Uint16(data[58:]), order.Uint16(data[60:]), order.Uint16(data[62:])
	} else {
		table, size, count, namesAt = uint64(order.Uint32(data[32:])), order.Uint16(data[46:]), order.Uint16(data[48:]), order.Uint16(data[50:])
	}
	if size < 40 || wide && size < 64 {
		return nil
	}
	part := func(offset, length uint64) []byte {
		if n := uint64(len(data)); offset > n || length > n-offset {
			return nil
		}
		return data[offset : offset+length]
	}
	entry := func(i uint16) (nameAt uint32, contents []byte) {
		h := part(table, uint64(size)*uint64(count))
		if h == nil || i >= count {
			return 0, nil
		}
		h = h[int(size)*int(i):]
		if wide {
			return order.Uint32(h), part(order.Uint64(h[24:]), order.Uint64(h[32:]))
		}
		return order.Uint32(h), part(uint64(order.Uint32(h[16:])), uint64(order.Uint32(h[20:])))
	}
	_, names := entry(namesAt)
	for i := range min(count, 100) {
		nameAt, contents := entry(i)
		if uint64(nameAt) < uint64(len(names)) && bytes.HasPrefix(names[nameAt:], []byte(name+"\x00")) {
			return contents
		}
	}
	return nil
}
