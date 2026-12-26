package honeypot

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The process is exposed to attackers, so it must be unable to run what they
// send, and to be used against others: no program is started, and no
// connection or DNS lookup leaves it. These tests list what may be used rather
// than what may not, so that they also stop what nobody has thought of. Extend
// the lists only if that stays true.

const (
	ssh    = "golang.org/x/crypto/ssh"
	expand = "mvdan.cc/sh/v3/expand"
)

// allowedImports may be used everywhere.
var allowedImports = words(`archive/tar archive/zip bufio bytes cmp compress/bzip2 compress/flate compress/gzip compress/zlib context
	crypto crypto/ecdsa crypto/ed25519 crypto/elliptic crypto/md5 crypto/rand crypto/rsa crypto/sha1 crypto/sha256 crypto/sha512
	embed encoding/base32 encoding/base64 encoding/binary encoding/hex encoding/json encoding/pem errors flag fmt
	github.com/BurntSushi/toml golang.org/x/crypto/blake2b hash hash/adler32 hash/crc32 hash/fnv hash/maphash io io/fs iter
	log/slog maps math math/big math/bits math/rand/v2 mvdan.cc/sh/v3/pattern mvdan.cc/sh/v3/syntax net/netip net/url path reflect regexp
	runtime runtime/debug runtime/metrics slices sort strconv strings sync sync/atomic time unicode unicode/utf16 unicode/utf8 ` + ssh + " " + expand)

// allowedIn are imports for some directories only. What attackers type is
// handled in internal/shell and internal/vfs, which have none of these.
var allowedIn = map[string][]string{
	// The shipper is another process, which attackers cannot reach.
	"crypto/tls":  words("cmd/shipper"),
	"crypto/x509": words("cmd/shipper"),
	"net/http":    words("cmd/shipper"),

	"net":           words("cmd/honeypot internal/config internal/service internal/ssh"),
	"os":            words("cmd/honeypot cmd/shipper internal/event internal/service internal/ssh"),
	"os/signal":     words("cmd/honeypot cmd/shipper"),
	"path/filepath": words("cmd/shipper internal/event internal/ssh"),
	"syscall":       words("cmd/honeypot cmd/shipper"),
}

// allowedNames are all that may be used of a package.
var allowedNames = map[string][]string{
	"net":     words("Addr Conn ErrClosed Listener SplitHostPort TCPAddr TCPConn"),
	"os":      words("Args ErrDeadlineExceeded Exit File Getenv Interrupt MkdirAll O_CREATE O_EXCL O_WRONLY Open OpenFile ReadDir ReadFile Remove Rename Stderr WriteFile"),
	"syscall": words("SIGTERM"),
	expand: words(`Arithm AssignValue Associative BracesSeq Config Document FieldsSeq Indexed Literal NameRef Pattern ReadFields
		String Unknown UnsetParameterError Variable`),
}

// bannedNames are in packages of which much else is used.
var bannedNames = map[string][]string{
	ssh:           words("Client Dial NewClient NewClientConn"),
	"archive/tar": words("FileInfoHeader"), // looks up users
}

func words(s string) []string { return strings.Fields(s) }

// violations returns what a source file uses against these rules.
func violations(path string, source any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, source, 0)
	if err != nil {
		return nil, err
	}
	dir := filepath.ToSlash(filepath.Dir(path))
	var found []string
	report := func(n ast.Node, format string, args ...any) {
		found = append(found, fmt.Sprintf("%s: %s", fset.Position(n.Pos()), fmt.Sprintf(format, args...)))
	}
	packages := map[string]string{} // local name to import path
	for _, imp := range file.Imports {
		name, _ := strconv.Unquote(imp.Path.Value)
		local := name[strings.LastIndexByte(name, '/')+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "." || local == "_" && name != "embed" {
			report(imp, "import of %s as %s hides what is used", name, local)
		}
		packages[local] = name
		if !strings.HasPrefix(name, "honeypot/internal/") && !slices.Contains(allowedImports, name) && !slices.Contains(allowedIn[name], dir) {
			report(imp, "import of %s", name)
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			pkg, ok := n.X.(*ast.Ident)
			if !ok || pkg.Obj != nil { // a variable
				return true
			}
			name := packages[pkg.Name]
			allowed, limited := allowedNames[name]
			if name == "net" && n.Sel.Name == "Listen" && dir == "cmd/honeypot" {
				return true
			}
			if limited && !slices.Contains(allowed, n.Sel.Name) || slices.Contains(bannedNames[name], n.Sel.Name) {
				report(n, "use of %s.%s", name, n.Sel.Name)
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && len(n.Args) > 0 {
				pkg, ok := sel.X.(*ast.Ident)
				if first, null := n.Args[0].(*ast.Ident); ok && null && packages[pkg.Name] == expand && first.Name == "nil" {
					report(n, "%s.%s without environ", expand, sel.Sel.Name)
				}
			}
		case *ast.CompositeLit:
			// Without our own variables, the library asks the real system for
			// the home directories of users, perhaps over the network.
			sel, ok := n.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Config" {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || packages[pkg.Name] != expand {
				return true
			}
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok && fmt.Sprint(kv.Key) == "Env" {
					if value, ok := kv.Value.(*ast.CompositeLit); ok && fmt.Sprint(value.Type) == "environ" {
						return true
					}
				}
			}
			report(n, "%s.Config without environ", expand)
		}
		return true
	})
	return found, nil
}

func TestNoExecutionOrOutboundTraffic(t *testing.T) {
	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && path == "third_party" {
			return filepath.SkipDir // see TestLibraries
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		checked++
		found, err := violations(path, nil)
		for _, v := range found {
			t.Error(v)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d source files found", checked)
	}
}

// The rules catch what they are meant to.
func TestRules(t *testing.T) {
	for _, bad := range []struct{ dir, imports, code string }{
		{"internal/ssh", `"net"`, `net.LookupHost("x")`},
		{"internal/ssh", `"net"`, `net.LookupAddr("192.0.2.1")`},
		{"internal/ssh", `"net"`, `net.DefaultResolver.LookupIPAddr(nil, "x")`},
		{"internal/ssh", `"net"`, `new(net.Resolver).LookupTXT(nil, "x")`},
		{"internal/ssh", `"net"`, `net.ResolveTCPAddr("tcp", "x:1")`},
		{"internal/ssh", `"net"`, `net.Dial("udp", "x:53")`},
		{"internal/ssh", `"net"`, `(&net.Dialer{}).Dial("tcp", "x:1")`},
		{"internal/ssh", `"net"`, `f := net.LookupMX; _ = f`},
		{"internal/ssh", `"net"`, `net.ListenPacket("udp", ":0")`},
		{"internal/ssh", `"net"`, `net.Listen("tcp", ":0")`},
		{"internal/ssh", `other "net"`, `other.LookupHost("x")`},
		{"internal/ssh", `. "net"`, `LookupHost("x")`},
		{"internal/shell", `"net"`, `var _ net.Conn`},
		{"internal/shell", `"os"`, `os.ReadFile("//server/share")`},
		{"internal/ssh", `"os"`, `os.StartProcess("x", nil, nil)`},
		{"internal/ssh", `"os/exec"`, `exec.Command("x")`},
		{"internal/ssh", `"os/user"`, `user.Lookup("x")`},
		{"internal/ssh", `"net/http"`, `http.Get("x")`},
		{"cmd/honeypot", `"net/http"`, `http.Get("x")`},
		{"internal/event", `"crypto/tls"`, `tls.Dial("tcp", "x", nil)`},
		{"cmd/shipper", `"net"`, `net.Dial("tcp", "x")`},
		{"cmd/shipper", `"os/exec"`, `exec.Command("x")`},
		{"internal/ssh", `"net/textproto"`, `textproto.Dial("tcp", "x")`},
		{"internal/ssh", `"crypto/tls"`, `tls.Dial("tcp", "x", nil)`},
		{"internal/ssh", `"log/syslog"`, `syslog.Dial("udp", "x", 0, "")`},
		{"internal/ssh", `"golang.org/x/sys/unix"`, `unix.Connect(0, nil)`},
		{"cmd/honeypot", `"syscall"`, `syscall.Connect(0, nil)`},
		{"internal/ssh", `gossh "golang.org/x/crypto/ssh"`, `gossh.Dial("tcp", "x", nil)`},
		{"internal/shell", `"archive/tar"`, `tar.FileInfoHeader(nil, "")`},
		{"internal/shell", `"mvdan.cc/sh/v3/expand"`, `expand.Fields(nil)`},
		{"internal/shell", `"mvdan.cc/sh/v3/expand"`, `_ = &expand.Config{NoUnset: true}`},
		{"internal/shell", `"mvdan.cc/sh/v3/expand"`, `expand.Literal(nil, word)`},
		{"internal/shell", `"mvdan.cc/sh/v3/expand"`, `_ = expand.Config{Env: other{}}`},
		{"internal/shell", `"mvdan.cc/sh/v3/interp"`, `interp.New()`},
	} {
		found, err := violations(bad.dir+"/x.go", "package x\nimport "+bad.imports+"\nfunc f() { "+bad.code+" }\n")
		if err != nil {
			t.Fatal(err)
		}
		if len(found) == 0 {
			t.Errorf("%s: %s is not noticed", bad.dir, bad.code)
		}
	}
	for _, good := range []struct{ dir, imports, code string }{
		{"cmd/honeypot", `"net"`, `net.Listen("tcp", ":2222")`},
		{"internal/service", `"net"`, `var c net.Conn; c.Close()`},
		{"internal/shell", `"mvdan.cc/sh/v3/expand"`, `_ = &expand.Config{Env: environ{sh}}`},
	} {
		if found, err := violations(good.dir+"/x.go", "package x\nimport "+good.imports+"\nfunc f() { "+good.code+" }\n"); err != nil || len(found) > 0 {
			t.Errorf("%s: %v %v", good.code, found, err)
		}
	}
}

// TestLibraries notices when another version of a library starts to use the
// network, programs or users of the real system.
func TestLibraries(t *testing.T) {
	known := map[string][]string{
		ssh:                          words("net os"),             // the parts for clients, which bannedNames excludes
		expand:                       words("os os/user syscall"), // a constant, see below, and an error
		"golang.org/x/sys/cpu":       words("os syscall"),         // to see what the CPU can do
		"github.com/BurntSushi/toml": words("os"),
		"mvdan.cc/sh/v3/fileutil":    words("os"),
	}
	risky := words("C crypto/tls log/syslog net net/http net/rpc net/smtp net/textproto os os/exec os/user plugin syscall golang.org/x/net golang.org/x/sys/unix golang.org/x/sys/windows")
	list := exec.Command("go", "list", "-deps", "-json=ImportPath,Standard,Imports,Dir,GoFiles", "./cmd/honeypot")
	list.Stderr = os.Stderr
	out, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for d := json.NewDecoder(strings.NewReader(string(out))); d.More(); {
		var p struct {
			ImportPath, Dir  string
			Standard         bool
			Imports, GoFiles []string
		}
		if err := d.Decode(&p); err != nil {
			t.Fatal(err)
		}
		if p.Standard || strings.HasPrefix(p.ImportPath, "honeypot/") {
			continue
		}
		seen++
		for _, name := range p.Imports {
			if slices.Contains(risky, name) && !slices.Contains(known[p.ImportPath], name) {
				t.Errorf("%s now imports %s: see what for", p.ImportPath, name)
			}
		}
		if p.ImportPath != expand {
			continue
		}
		// It may ask for users in one place only, where environ prevents it.
		var uses []string
		for _, name := range p.GoFiles {
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(p.Dir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "user" && pkg.Obj == nil {
						uses = append(uses, sel.Sel.Name)
					}
				}
				return true
			})
		}
		if !slices.Equal(uses, []string{"Lookup"}) {
			t.Errorf("%s uses of os/user: %v", expand, uses)
		}
	}
	if seen == 0 {
		t.Error("no libraries found")
	}
}
