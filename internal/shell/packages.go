package shell

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// dpkg and apt. Packages that attackers like are taken from the archive of
// Ubuntu 24.04, with the sizes and dependencies that apt really shows.

func init() {
	register(map[string]func(*call) int{
		"dpkg": dpkg, "dpkg-query": dpkg, "apt": apt, "apt-get": apt, "apt-cache": aptCache, "apt-mark": aptMark, "apt-key": aptKey, "add-apt-repository": addRepository, "apt-add-repository": addRepository,
	})
}

// available describes a package in the archive.
type available struct {
	name, version, suite, arch string
	suites                     []string
	size, installed            int64
	commands                   []string
	section, summary           string
}

// archive has a line for every package, and before these one starting with
// "=" for packages of which it is known what else they need.
var archive = sync.OnceValue(func() string { return "\n" + string(readImage("available")) })

func archiveLine(start string) (string, bool) {
	data := archive()
	at := strings.Index(data, "\n"+start+"\t")
	if at < 0 {
		return "", false
	}
	line, _, _ := strings.Cut(data[at+1:], "\n")
	return line, true
}

func parseAvailable(line string) available {
	f := strings.Split(line, "\t")
	size, _ := strconv.ParseInt(f[4], 10, 64)
	installed, _ := strconv.ParseInt(f[5], 10, 64)
	var programs []string
	if f[6] != "" {
		programs = strings.Split(f[6], ",")
	}
	suites := strings.Split(f[2], ",")
	slices.SortStableFunc(suites, func(a, b string) int {
		return boolInt(strings.Contains(b, "-updates/")) - boolInt(strings.Contains(a, "-updates/"))
	})
	suite := suites[0]
	for _, s := range suites {
		if strings.Contains(s, "-updates/") {
			suite = s
		}
	}
	return available{f[0], f[1], suite, f[3], suites, size, installed * 1024, programs, f[7], f[8]}
}

func findAvailable(name string) (available, bool) {
	if strings.ContainsAny(name, "\n\t=") {
		return available{}, false
	}
	line, ok := archiveLine(name)
	if !ok {
		return available{}, false
	}
	return parseAvailable(line), true
}

// providers returns the packages with a program of that name.
func providers(program string) (list []available) {
	for line := range strings.SplitSeq(archive(), "\n") {
		if strings.HasPrefix(line, "=") || !strings.Contains(line, program) {
			continue
		}
		if f := strings.Split(line, "\t"); len(f) == 9 && slices.Contains(strings.Split(f[6], ","), program) {
			list = append(list, parseAvailable(line))
		}
	}
	slices.SortStableFunc(list, func(a, b available) int {
		return boolInt(strings.HasSuffix(b.suite, "/main")) - boolInt(strings.HasSuffix(a.suite, "/main"))
	})
	return list
}

var packageField = regexp.MustCompile(`\$\{[^}]*\}`)

// extraPrograms has the names of installed programs by build ID.
var extraPrograms sync.Map

// installed lists the packages of the machine.
func (s *machine) installed() []debPackage {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if len(s.state.packages) == 0 {
		return packages()
	}
	var list []debPackage
	for _, p := range packages() {
		if _, changed := s.state.packages[p.name]; !changed {
			list = append(list, p)
		}
	}
	for _, p := range s.state.packages {
		if p != nil {
			list = append(list, *p)
		}
	}
	slices.SortFunc(list, func(a, b debPackage) int { return strings.Compare(a.name, b.name) })
	return list
}

func (s *machine) findInstalled(name string) (debPackage, bool) {
	name = strings.TrimSuffix(name, ":amd64")
	for _, p := range s.installed() {
		if strings.TrimSuffix(p.name, ":amd64") == name {
			return p, true
		}
	}
	return debPackage{}, false
}

func (s *machine) setPackage(name string, p *debPackage) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.packages == nil {
		s.state.packages = map[string]*debPackage{}
	}
	s.state.packages[name] = p
}

// control describes a package the way "dpkg -s" does.
func (p debPackage) control() string {
	name := strings.TrimSuffix(p.name, ":amd64")
	data := statusFile()
	at := strings.Index(data, "\nPackage: "+name+"\n")
	if at < 0 {
		return "Package: " + name + "\nStatus: install ok installed\nPriority: " + p.priority + "\nSection: " + cmpOr(p.section, "utils") + "\nInstalled-Size: " + p.size +
			"\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: " + p.arch + "\nVersion: " + p.version + "\nDescription: " + p.summary + "\n\n"
	}
	end := strings.Index(data[at:], "\n\n")
	if end < 0 {
		return data[at+1:]
	}
	return data[at+1:at+end] + "\n\n"
}

// statusFile is the database of dpkg, with an empty line in front.
var statusFile = sync.OnceValue(func() string { return "\n" + string(readImage("status")) })

func dpkg(c *call) int {
	query := c.args[0] == "dpkg-query"
	args := c.args[1:]
	fail := func(status int, format string, a ...any) int {
		c.printfErr("%s: "+format+"\n", append([]any{c.args[0]}, a...)...)
		return status
	}
	format := ""
	action := ""
	var names []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case !strings.HasPrefix(arg, "-") || arg == "-":
			names = append(names, arg)
		case strings.HasPrefix(arg, "-f=") || strings.HasPrefix(arg, "--showformat="):
			_, format, _ = strings.Cut(arg, "=")
		case strings.HasPrefix(arg, "-f") && query:
			if format = arg[2:]; format == "" && i+1 < len(args) {
				i++
				format = args[i]
			}
		case strings.HasPrefix(arg, "--force") || strings.HasPrefix(arg, "--admindir") || strings.HasPrefix(arg, "--root") || arg == "--no-pager" || arg == "-a" || arg == "--pending" || arg == "-E" || arg == "-G":
		case action == "":
			if action = arg; strings.HasPrefix(arg, "-W") && len(arg) > 2 {
				action, format = "-W", strings.TrimPrefix(arg[2:], "f=")
			}
			if strings.HasPrefix(arg, "-Wf") {
				format = strings.TrimPrefix(arg[3:], "=")
				if format == "" && i+1 < len(args) {
					i++
					format = args[i]
				}
			}
		default:
			return c.dpkgHint("conflicting actions %s and %s", dpkgOption(arg), dpkgOption(action))
		}
	}
	missing := func(name, option string) {
		c.printfErr("dpkg-query: package '%s' is not installed%s\n", name, option)
	}
	switch action {
	case "":
		if query {
			c.printfErr("dpkg-query: error: need an action option\n\nUse --help for help about querying packages.\n")
			return 2
		}
		c.replay("dpkg")
		return 2
	case "--print-architecture":
		c.printf("amd64\n")
	case "--print-foreign-architectures":
	case "--help", "-?", "--version":
		if action == "-?" {
			action = "--help"
		}
		c.replay(c.args[0] + " " + action)
	case "-l", "--list":
		return c.dpkgList(names)
	case "-s", "--status", "-p", "--print-avail":
		status := 0
		if len(names) == 0 {
			for _, p := range c.installed() {
				io.WriteString(c.out, p.control())
			}
			return 0
		}
		for i, name := range names {
			p, ok := c.findInstalled(name)
			if !ok {
				missing(name, " and no information is available")
				c.printfErr("Use dpkg --info (= dpkg-deb --info) to examine archive files.\n")
				status = 1
				continue
			}
			text := p.control()
			if i == len(names)-1 {
				text = strings.TrimSuffix(text, "\n")
			}
			io.WriteString(c.out, text)
		}
		return status
	case "-W", "--show":
		status := 0
		text := cmpOr(format, "${binary:Package}\\t${Version}\\n")
		text, _ = unescapeText(text, formatEscapes)
		show := func(p debPackage) {
			c.printf("%s", packageField.ReplaceAllStringFunc(text, func(s string) string {
				name, width, _ := strings.Cut(s[2:len(s)-1], ";")
				value := p.field(name)
				if n, err := strconv.Atoi(width); err == nil {
					value = fmt.Sprintf("%*s", max(-500, min(500, n)), value)
				}
				return value
			}))
		}
		if len(names) == 0 {
			for _, p := range c.installed() {
				show(p)
			}
		}
		for _, name := range names {
			found := false
			for _, p := range c.installed() {
				if match(name, strings.TrimSuffix(p.name, ":amd64")) || p.name == name {
					show(p)
					found = true
				}
			}
			if !found {
				c.printfErr("dpkg-query: no packages found matching %s\n", name)
				status = 1
			}
		}
		return status
	case "-L", "--listfiles":
		if len(names) == 0 {
			c.printfErr("dpkg-query: error: --listfiles needs at least one package name argument\n\nUse --help for help about querying packages.\n")
			return 2
		}
		status := 0
		for i, name := range names {
			if i > 0 {
				c.printf("\n")
			}
			p, ok := c.findInstalled(name)
			if !ok {
				missing(name, "")
				c.printfErr("Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n")
				status = 1
				continue
			}
			io.WriteString(c.out, c.read("/var/lib/dpkg/info/"+p.name+".list"))
		}
		return status
	case "-S", "--search":
		if len(names) == 0 {
			c.printfErr("dpkg-query: error: --search needs at least one file name pattern argument\n\nUse --help for help about querying packages.\n")
			return 2
		}
		status := 0
		for _, name := range names {
			if !c.dpkgSearch(name) {
				if !strings.HasPrefix(name, "/") && !strings.ContainsAny(name, "*?[") {
					name = "*" + name + "*"
				}
				c.printfErr("dpkg-query: no path found matching pattern %s\n", name)
				status = 1
			}
		}
		return status
	case "--get-selections":
		for _, p := range c.installed() {
			if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return match(n, strings.TrimSuffix(p.name, ":amd64")) }) {
				tabs := max(1, (48-len(p.name)+7)/8)
				c.printf("%s%sinstall\n", p.name, strings.Repeat("\t", tabs))
			}
		}
	case "-V", "--verify", "--audit", "-C", "--configure", "--clear-avail", "--update-avail", "--set-selections":
	case "--compare-versions":
		if len(names) != 3 {
			return c.dpkgHint("--compare-versions takes three arguments: <version> <relation> <version>")
		}
		order := compareDebian(names[0], names[2])
		result, ok := map[string]bool{"lt": order < 0, "le": order <= 0, "eq": order == 0, "ne": order != 0, "ge": order >= 0, "gt": order > 0, "<<": order < 0, "<=": order <= 0, "=": order == 0, ">=": order >= 0, ">>": order > 0, "<": order <= 0, ">": order >= 0,
			"lt-nl": order < 0, "le-nl": order <= 0, "ge-nl": order >= 0, "gt-nl": order > 0}[names[1]]
		if !ok {
			return c.dpkgHint("--compare-versions bad relation")
		}
		return boolStatus(result)
	case "-r", "-P", "--purge", "--remove", "-i", "--install", "--unpack", "-A":
		if len(names) == 0 {
			what, name := "package archive file", cmpOr(dpkgOptions[action], action)
			if name == "--remove" || name == "--purge" {
				what, name = "package name", name+" (without --pending)"
			}
			c.dpkgHint("%s needs at least one %s argument", name, what)
			return 2
		}
		if c.user.UID != 0 {
			return fail(2, "error: requested operation requires superuser privilege")
		}
		if action == "-r" || action == "-P" || action == "--remove" || action == "--purge" {
			for _, name := range names {
				p, ok := c.findInstalled(name)
				if !ok {
					c.printfErr("dpkg: warning: ignoring request to remove %s which isn't installed\n", name)
					continue
				}
				c.databaseProgress()
				c.removePackage(p)
			}
			return 0
		}
		var failed []string
		for _, name := range names {
			switch data, err := c.readFile(name); {
			case err != nil:
				c.printfErr("dpkg: error: cannot access archive '%s': %s\n", name, err)
				return 2
			case !strings.HasPrefix(data, "!<arch>\ndebian"):
				c.printfErr("dpkg-deb: error: '%s' is not a Debian format archive\n", name)
			default:
				c.printfErr("dpkg-deb: error: archive '%s' has premature member 'control.tar.xz' before 'debian-binary', giving up\n", name)
			}
			c.printfErr("dpkg: error processing archive %s (--install):\n dpkg-deb --control subprocess returned error exit status 2\n", name)
			failed = append(failed, name)
		}
		c.printfErr("Errors were encountered while processing:\n %s\n", strings.Join(failed, "\n "))
		return 1
	case "-I", "--info", "-c", "--contents", "-x", "--extract", "-e", "--control", "-X":
		if len(names) == 0 {
			c.printfErr("dpkg-deb: error: %s needs a .deb filename argument\n\nType dpkg-deb --help for help about manipulating *.deb files;\nType dpkg --help for help about installing and deinstalling packages.\n", cmpOr(dpkgOptions[action], action))
			return 2
		}
		if _, err := c.open(names[0]); err != nil {
			c.printfErr("dpkg-deb: error: failed to read archive '%s': %s\n", names[0], err)
			return 2
		}
		c.printfErr("dpkg-deb: error: '%s' is not a Debian format archive\n", names[0])
		return 2
	default:
		if query {
			c.printfErr("dpkg-query: error: unknown option %s\n\nUse --help for help about querying packages.\n", action)
			return 2
		}
		return c.dpkgHint("unknown option %s", action)
	}
	return 0
}

func (p debPackage) field(name string) string {
	switch name {
	case "Package", "package":
		return strings.TrimSuffix(p.name, ":amd64")
	case "binary:Package":
		return p.name
	case "Version":
		return p.version
	case "Architecture":
		return p.arch
	case "Installed-Size":
		return p.size
	case "binary:Summary":
		return p.summary
	case "db:Status-Abbrev":
		return "ii "
	case "db:Status-Status":
		return "installed"
	case "db:Status-Want":
		return "install"
	case "Status":
		return "install ok installed"
	}
	for line := range strings.SplitSeq(p.control(), "\n") {
		if value, ok := strings.CutPrefix(line, name+": "); ok {
			return value
		}
	}
	if name == "Essential" {
		return "no"
	}
	return ""
}

func (c *call) dpkgList(names []string) int {
	var list []debPackage
	status := 0
	all := c.installed()
	seen := map[string]bool{}
	for _, name := range names {
		found := false
		for _, p := range all {
			if short := strings.TrimSuffix(p.name, ":amd64"); match(name, short) || name == p.name {
				if found = true; !seen[p.name] {
					seen[p.name] = true
					list = append(list, p)
				}
			}
		}
		if !found {
			defer c.printfErr("dpkg-query: no packages found matching %s\n", name)
			status = 1
		}
	}
	if len(names) == 0 {
		list = all
	}
	if len(list) == 0 {
		return status
	}
	slices.SortFunc(list, func(a, b debPackage) int { return strings.Compare(a.name, b.name) })
	name, version, arch, summary := 14, 12, 12, 0
	for _, p := range list {
		name, version, summary = max(name, len(p.name)), max(version, len(p.version)), max(summary, len(p.summary))
	}
	columns := 80
	if c.toTTY(c.out) {
		columns = c.screenWidth()
		summary = 0
	}
	summary = max(summary, columns-6-name-version-arch, 11)
	c.printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
	c.printf("||/ %-*s %-*s %-*s Description\n+++-%s-%s-%s-%s\n", name, "Name", version, "Version", arch, "Architecture", strings.Repeat("=", name), strings.Repeat("=", version), strings.Repeat("=", arch), strings.Repeat("=", summary))
	for _, p := range list {
		c.printf("ii  %-*s %-*s %-*s %s\n", name, p.name, version, p.version, arch, p.arch, p.summary[:min(len(p.summary), summary)])
	}
	return status
}

func (c *call) dpkgSearch(pat string) bool {
	matches := func(name string) bool { return strings.Contains(name, pat) }
	if strings.ContainsAny(pat, "*?[\\") {
		matches = func(name string) bool { return match(pat, name) }
	} else if strings.HasPrefix(pat, "/") {
		matches = func(name string) bool { return name == pat }
	}
	var names []string
	owners := map[string][]string{}
	for _, p := range c.installed() {
		for line := range strings.Lines(c.read("/var/lib/dpkg/info/" + p.name + ".list")) {
			if line = strings.TrimSuffix(line, "\n"); matches(line) {
				if owners[line] == nil {
					names = append(names, line)
				}
				owners[line] = append(owners[line], p.name)
			}
		}
		if !c.alive() {
			break
		}
	}
	for _, name := range names {
		c.printf("%s: %s\n", strings.Join(owners[name], ", "), name)
	}
	return len(names) > 0
}

const dpkgHelp = `
Type dpkg --help for help about installing and deinstalling packages [*];
Use 'apt' or 'aptitude' for user-friendly package management;
Type dpkg -Dhelp for a list of dpkg debug flag values;
Type dpkg --force-help for a list of forcing options;
Type dpkg-deb --help for help about manipulating *.deb files;

Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !
`

func (c *call) dpkgHint(format string, a ...any) int {
	c.printfErr("dpkg: error: "+format+"\n%s", append(a, dpkgHelp)...)
	return 2
}

var dpkgOptions = map[string]string{"-i": "--install", "-r": "--remove", "-P": "--purge", "-A": "--record-avail", "-l": "--list", "-s": "--status", "-L": "--listfiles", "-S": "--search", "-W": "--show", "-I": "--info", "-c": "--contents", "-x": "--extract", "-X": "--vextract", "-e": "--control", "-V": "--verify", "-C": "--audit", "-p": "--print-avail"}

// dpkgOption names an option as dpkg does: -s (--status).
func dpkgOption(flag string) string {
	if long := dpkgOptions[flag]; long != "" {
		return flag + " (" + long + ")"
	}
	return flag
}

// compareDebian compares versions of packages: 1:1.0~rc1-2.
func compareDebian(a, b string) int {
	split := func(v string) (epoch int, upstream, revision string) {
		if e, rest, ok := strings.Cut(v, ":"); ok {
			epoch, _ = strconv.Atoi(e)
			v = rest
		}
		if at := strings.LastIndexByte(v, '-'); at >= 0 {
			return epoch, v[:at], v[at+1:]
		}
		return epoch, v, ""
	}
	order := func(s string, i int) int {
		switch {
		case i >= len(s) || isDigit(s[i], 10):
			return 0
		case s[i] == '~':
			return -1
		case s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z':
			return int(s[i])
		}
		return int(s[i]) + 256
	}
	part := func(a, b string) int {
		i, j := 0, 0
		for i < len(a) || j < len(b) {
			for i < len(a) && !isDigit(a[i], 10) || j < len(b) && !isDigit(b[j], 10) {
				if n := order(a, i) - order(b, j); n != 0 {
					return n
				}
				i, j = i+1, j+1
			}
			number := func(s string, at *int) string {
				start := *at
				for *at < len(s) && isDigit(s[*at], 10) {
					*at++
				}
				return strings.TrimLeft(s[min(start, len(s)):min(*at, len(s))], "0")
			}
			x, y := number(a, &i), number(b, &j)
			if len(x) != len(y) {
				return len(x) - len(y)
			}
			if n := strings.Compare(x, y); n != 0 {
				return n
			}
		}
		return 0
	}
	e1, u1, r1 := split(a)
	e2, u2, r2 := split(b)
	if e1 != e2 {
		return e1 - e2
	}
	if n := part(u1, u2); n != 0 {
		return n
	}
	return part(r1, r2)
}

// aptSize writes sizes as apt does: 12.7 kB.
func aptSize(n int64) string {
	size := float64(n)
	for i, unit := range []string{"", "k", "M", "G", "T"} {
		if size < 100 && i != 0 {
			return fmt.Sprintf("%.1f %sB", size, unit)
		}
		if size < 10000 {
			return fmt.Sprintf("%.0f %sB", size, unit)
		}
		size /= 1000
	}
	return "0 B"
}

// aptError starts a message that apt prints before it knows whether there is
// a terminal.
func aptError(tool string) string {
	if tool == "apt" {
		return "\x1b[1;31mE: \x1b[0m"
	}
	return "E: "
}

func apt(c *call) int {
	tool := c.args[0]
	var words []string
	yes, quiet, dry, only := false, 0, false, false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			words = append(words, arg)
			continue
		}
		if name, _, _ := strings.Cut(arg, "="); strings.HasPrefix(arg, "--") {
			switch name {
			case "--yes", "--assume-yes", "--force-yes", "--allow-unauthenticated":
				yes = true
			case "--quiet":
				quiet++
			case "--dry-run", "--simulate", "--just-print", "--no-act", "--recon":
				dry = true
			case "--download-only":
				only = true
			case "--help":
				c.replay(tool + " --help")
				return 0
			case "--version":
				c.replay(tool + " --version")
				return 0
			case "--option", "--target-release", "--config-file":
				if !strings.Contains(arg, "=") {
					i++
				}
			case "--no-install-recommends", "--install-recommends", "--install-suggests", "--fix-broken", "--fix-missing", "--purge", "--reinstall", "--only-upgrade", "--no-upgrade", "--upgradable", "--upgradeable", "--installed", "--all-versions", "--allow-downgrades", "--allow-remove-essential", "--allow-change-held-packages", "--allow-releaseinfo-change", "--allow-insecure-repositories", "--no-allow-insecure-repositories", "--auto-remove", "--autoremove", "--ignore-missing", "--ignore-hold", "--no-remove", "--show-progress", "--verbose-versions", "--with-new-pkgs", "--trivial-only", "--no-download", "--print-uris", "--show-upgraded", "--names-only", "--full", "--manual-installed", "--list-cleanup", "--no-list-cleanup", "--build", "--compile", "--assume-no":
				words = append(words, arg)
			default:
				c.printfErr(aptError(tool)+"Command line option %s is not understood in combination with the other options"+map[bool]string{true: "\x1b[0m"}[tool == "apt"]+"\n", arg)
				return 100
			}
			continue
		}
	letters:
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'y':
				yes = true
			case 'q':
				quiet++
			case 's':
				dry = true
			case 'd':
				only = true
			case 'h':
				c.replay(tool + " --help")
				return 0
			case 'v':
				c.replay(tool + " --version")
				return 0
			case 'o', 't', 'c', 'a':
				if j+1 == len(arg) && arg[j] != 'a' {
					i++
				}
				break letters
			case '=':
				if n, err := strconv.Atoi(arg[j+1:]); err == nil {
					quiet = n
				}
				break letters
			case 'f', 'm', 'u', 'V', 'b', 'i', 'P', 'n':
			default:
				c.printfErr(aptError(tool)+"Command line option '%c' [from %s] is not understood in combination with the other options."+map[bool]string{true: "\x1b[0m"}[tool == "apt"]+"\n", arg[j], arg)
				return 100
			}
		}
	}
	options := map[string]bool{}
	words = slices.DeleteFunc(words, func(w string) bool {
		if strings.HasPrefix(w, "--") {
			options[w] = true
		}
		return options[w]
	})
	if len(words) == 0 {
		c.replay(tool)
		return 0
	}
	terminal := c.toTTY(c.out)
	if tool == "apt" && !terminal {
		c.printfErr("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n")
	}
	out := c.out
	if quiet > 1 {
		out = io.Discard
	}
	say := func(format string, a ...any) { fmt.Fprintf(out, format, a...) }
	step := func(text string, took time.Duration) {
		say("%s...", text)
		c.wait(took)
		if terminal && quiet == 0 {
			say(" Done")
		}
		say("\n")
	}
	lists := func() {
		step("Reading package lists", 400*time.Millisecond)
		step("Building dependency tree", 120*time.Millisecond)
		step("Reading state information", 20*time.Millisecond)
	}
	locked := func() bool {
		if c.user.UID == 0 || dry {
			return false
		}
		c.printfErr("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n")
		return true
	}
	names := words[1:]
	switch words[0] {
	case "help":
		c.replay(tool + " --help")
		return 0
	case "moo":
		c.printf("                 (__) \n                 (oo) \n           /------\\/ \n          / |    ||   \n         *  /\\---/\\ \n            ~~   ~~   \n...\"Have you mooed today?\"...\n")
		return 0
	case "update":
		return c.aptUpdate(say, step, tool)
	case "install", "reinstall", "satisfy":
		if locked() {
			return 100
		}
		return c.aptInstall(names, aptOptions{yes: yes, dry: dry, only: only, terminal: terminal, tool: tool}, say, lists)
	case "remove", "purge", "autoremove", "autopurge":
		if locked() {
			return 100
		}
		lists()
		var gone []debPackage
		for _, name := range names {
			p, ok := c.findInstalled(name)
			if ok {
				gone = append(gone, p)
			} else if _, known := findAvailable(name); known {
				say("Package '%s' is not installed, so not removed\n", name)
			} else {
				c.printfErr("E: Unable to locate package %s\n", name)
				return 100
			}
		}
		if len(gone) == 0 {
			say("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
			return 0
		}
		var essential []string
		for _, p := range gone {
			if strings.Contains(p.control(), "\nEssential: yes\n") {
				essential = append(essential, strings.TrimSuffix(p.name, ":amd64"))
			}
		}
		var list []string
		var freed int64
		mark := map[bool]string{true: "*"}[words[0] == "purge" || options["--purge"]]
		for _, p := range gone {
			list = append(list, p.name+mark)
			n, _ := strconv.ParseInt(p.size, 10, 64)
			freed += n * 1024
		}
		say("The following packages will be REMOVED:\n%s", wrapNames(list, c.screenWidth()))
		if len(essential) > 0 {
			say("WARNING: The following essential packages will be removed.\nThis should NOT be done unless you know exactly what you are doing!\n%s", wrapNames(essential, c.screenWidth()))
		}
		say("0 upgraded, 0 newly installed, %d to remove and 0 not upgraded.\n", len(gone))
		if dry {
			for _, p := range gone {
				say("%s %s [%s]\n", map[bool]string{true: "Purg", false: "Remv"}[mark != ""], strings.TrimSuffix(p.name, ":amd64"), p.version)
			}
			return 0
		}
		say("After this operation, %s disk space will be freed.\n", aptSize(freed))
		if len(essential) > 0 {
			if yes || c.tty == nil {
				c.printfErr("E: Essential packages were removed and -y was used without --allow-remove-essential.\n")
				return 100
			}
			say("You are about to do something potentially harmful.\nTo continue type in the phrase 'Yes, do as I say!'\n ?] ")
			if line, _ := readLine(bufio.NewReaderSize(oneByOne{c.in}, 16)); line != "Yes, do as I say!" {
				say("Abort.\n")
				return 1
			}
		}
		if !yes && !c.aptConfirm() {
			return 1
		}
		out := c.out
		if quiet > 1 {
			defer func() { c.out = out }()
			c.out = io.Discard
		}
		c.databaseProgress()
		for _, p := range gone {
			c.removePackage(p)
		}
		c.printf("Processing triggers for man-db (2.12.0-4build2) ...\n")
		return 0
	case "upgrade", "dist-upgrade", "full-upgrade", "dselect-upgrade":
		if locked() {
			return 100
		}
		lists()
		step("Calculating upgrade", 300*time.Millisecond)
		say("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
		return 0
	case "check", "build-dep":
		if locked() {
			return 100
		}
		lists()
		return 0
	case "clean", "autoclean", "auto-clean":
		if c.user.UID != 0 {
			c.printfErr("E: Could not open lock file /var/cache/apt/archives/lock - open (13: Permission denied)\nE: Unable to lock directory /var/cache/apt/archives/\n")
			return 100
		}
		if words[0] != "clean" {
			lists()
		}
		return 0
	case "download", "source", "changelog":
		if words[0] == "source" {
			step("Reading package lists", 300*time.Millisecond)
			c.printfErr("E: You must put some 'deb-src' URIs in your sources.list\n")
			return 100
		}
		for i, name := range names {
			p, ok := findAvailable(name)
			if !ok {
				c.printfErr("E: Unable to locate package %s\n", name)
				return 100
			}
			say("Get:%d http://archive.ubuntu.com/ubuntu %s amd64 %s %s %s [%s]\nFetched %s in 0s (%s/s)\n", i+1, p.suite, p.name, p.arch, p.version, aptSize(p.size), aptSize(p.size), aptSize(p.size*7))
			c.save(p.file(), []byte("!<arch>\ndebian-binary   1711547436  0     0     100644  4         `\n2.0\n"))
		}
		return 0
	case "list":
		if tool == "apt" {
			return c.aptList(names, options)
		}
	case "show", "search", "policy", "depends", "rdepends", "showsrc":
		if tool == "apt" {
			return aptCache(c)
		}
	case "edit-sources":
		return 0
	}
	c.printfErr("E: Invalid operation %s\n", words[0])
	return 100
}

// file is the name of the archive with a package.
func (p available) file() string {
	return p.name + "_" + strings.ReplaceAll(p.version, ":", "%3a") + "_" + p.arch + ".deb"
}

// full is the name that dpkg uses for libraries.
func (p available) full() string {
	if section := path.Base(p.section); p.arch == "amd64" && strings.HasPrefix(p.name, "lib") && (section == "libs" || section == "libdevel") {
		return p.name + ":amd64"
	}
	return p.name
}

func wrapNames(names []string, columns int) string {
	var b strings.Builder
	line := " "
	for _, name := range names {
		if len(line)+1+len(name) >= columns && line != " " {
			b.WriteString(line + "\n")
			line = " "
		}
		line += " " + name
	}
	return b.String() + line + "\n"
}

func (c *call) aptUpdate(say func(string, ...any), step func(string, time.Duration), tool string) int {
	if c.user.UID != 0 {
		step("Reading package lists", 200*time.Millisecond)
		c.printfErr("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/\nW: Problem unlinking the file /var/cache/apt/pkgcache.bin - RemoveCaches (13: Permission denied)\nW: Problem unlinking the file /var/cache/apt/srcpkgcache.bin - RemoveCaches (13: Permission denied)\n")
		return 100
	}
	c.state.mu.Lock()
	fresh := !c.state.updated
	c.state.updated = true
	c.state.mu.Unlock()
	const main, security = "http://archive.ubuntu.com/ubuntu", "http://security.ubuntu.com/ubuntu"
	if !fresh {
		for i, suite := range []string{main + " noble", main + " noble-updates", main + " noble-backports", security + " noble-security"} {
			c.wait(time.Duration(30+randomInt(60)) * time.Millisecond)
			say("Hit:%d %s InRelease\n", i+1, suite)
		}
	} else {
		var total int64
		say("Hit:1 %s noble InRelease\n", main)
		for i, item := range []struct {
			text string
			size int64
		}{
			{main + " noble-updates InRelease", 126_000}, {security + " noble-security InRelease", 126_000}, {main + " noble-backports InRelease", 126_000},
			{main + " noble-updates/main amd64 Packages", 1_792_400}, {main + " noble-updates/main amd64 Components", 255_100}, {main + " noble-updates/restricted amd64 Packages", 2_914_000},
			{main + " noble-updates/universe amd64 Packages", 1_594_300}, {main + " noble-updates/universe amd64 Components", 537_200}, {main + " noble-updates/multiverse amd64 Components", 886},
			{security + " noble-security/main amd64 Packages", 1_466_000}, {security + " noble-security/main amd64 Components", 21_600}, {security + " noble-security/universe amd64 Packages", 978_300},
			{security + " noble-security/restricted amd64 Components", 212}, {main + " noble-backports/main amd64 Components", 6342}, {main + " noble-backports/universe amd64 Components", 13_600},
		} {
			c.wait(time.Duration(20+randomInt(60)) * time.Millisecond)
			say("Get:%d %s [%s]\n", i+2, item.text, aptSize(item.size))
			total += item.size
		}
		c.wait(400 * time.Millisecond)
		say("Fetched %s in 2s (%s/s)\n", aptSize(total), aptSize(total/2+int64(randomInt(200_000))))
	}
	step("Reading package lists", 700*time.Millisecond)
	if tool == "apt" {
		step("Building dependency tree", 100*time.Millisecond)
		step("Reading state information", 20*time.Millisecond)
		say("All packages are up to date.\n")
	}
	return 0
}

type aptOptions struct {
	yes, dry, only, terminal bool
	tool                     string
}

func (c *call) aptConfirm() bool {
	c.printf("Do you want to continue? [Y/n] ")
	if c.tty == nil {
		c.printf("Abort.\n")
		return false
	}
	line, err := readLine(bufio.NewReaderSize(oneByOne{c.in}, 16))
	line = strings.ToLower(strings.TrimSpace(line))
	if err != nil || line != "" && !strings.HasPrefix("yes", line) {
		c.printf("Abort.\n")
		return false
	}
	return true
}

func (c *call) aptInstall(names []string, o aptOptions, say func(string, ...any), lists func()) int {
	for _, name := range names {
		if strings.Contains(name, "/") && strings.HasSuffix(name, ".deb") {
			say("Reading package lists...\n")
			c.printfErr("E: Unsupported file %s given on commandline\n", name)
			return 100
		}
	}
	lists()
	var fresh, wanted, suggested []string
	missing, failed := false, false
	for _, name := range names {
		name, version, _ := strings.Cut(name, "=")
		name = strings.TrimSuffix(name, ":amd64")
		if base, suite, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(suite, "noble") {
			name = base
		}
		if p, ok := c.findInstalled(name); ok {
			say("%s is already the newest version (%s).\n", strings.TrimSuffix(p.name, ":amd64"), p.version)
			continue
		}
		if p, ok := findAvailable(name); ok && version != "" && !match(version, p.version) {
			c.printfErr("E: Version '%s' for '%s' was not found\n", version, name)
			failed = true
			continue
		}
		line, known := archiveLine("=\t" + name)
		if known {
			f := strings.Split(line, "\t")
			if f[6] != "" {
				text := strings.ReplaceAll(f[6], `\n`, "\n")
				if before, message, ok := strings.Cut(text, "E: "); ok {
					say("%s", before)
					c.printfErr("E: %s", message)
				}
				failed = true
				continue
			}
			if f[5] != "" {
				say("Note, selecting '%s' instead of '%s'\n", f[5], name)
				if p, ok := c.findInstalled(f[5]); ok {
					say("%s is already the newest version (%s).\n", f[5], p.version)
					continue
				}
				name = f[5]
			}
			fresh = append(fresh, strings.Fields(f[2])...)
			suggested = append(suggested, strings.Fields(strings.ReplaceAll(f[3], "|", " "))...)
			wanted = append(wanted, name)
			continue
		}
		if _, ok := findAvailable(name); !ok {
			c.printfErr("E: Unable to locate package %s\n", name)
			if strings.ContainsAny(name, ".*?+") {
				c.printfErr("E: Couldn't find any package by glob '%s'\n", name)
			}
			missing = true
			continue
		}
		fresh, wanted = append(fresh, name), append(wanted, name)
	}
	if missing || failed {
		return 100
	}
	slices.Sort(fresh)
	source := func(p available) string {
		var list []string
		for _, suite := range p.suites {
			list = append(list, "Ubuntu:24.04/"+strings.Split(suite, "/")[0])
		}
		return strings.Join(list, ", ")
	}
	fresh = slices.DeleteFunc(slices.Compact(fresh), func(name string) bool { _, ok := c.findInstalled(name); return ok })
	if len(fresh) == 0 {
		say("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
		return 0
	}
	var list []available
	var extra []string
	var download, size int64
	for _, name := range fresh {
		p, ok := findAvailable(name)
		if !ok {
			continue
		}
		list = append(list, p)
		download, size = download+p.size, size+p.installed
		if !slices.Contains(wanted, name) {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		say("The following additional packages will be installed:\n%s", wrapNames(extra, c.screenWidth()))
	}
	slices.Sort(suggested)
	if suggested = slices.Compact(suggested); len(suggested) > 0 {
		say("Suggested packages:\n%s", wrapNames(suggested, c.screenWidth()))
	}
	say("The following NEW packages will be installed:\n%s0 upgraded, %d newly installed, 0 to remove and 0 not upgraded.\n", wrapNames(fresh, c.screenWidth()), len(list))
	// What others need comes first.
	rank := func(p available) int {
		switch {
		case slices.Contains(wanted, p.name):
			return 2
		case strings.HasPrefix(p.name, "lib"):
			return 0
		}
		return 1
	}
	slices.SortStableFunc(list, func(a, b available) int { return rank(a) - rank(b) })
	if o.dry {
		for _, p := range list {
			say("Inst %s (%s %s [%s])\n", p.name, p.version, source(p), p.arch)
		}
		for _, p := range list {
			say("Conf %s (%s %s [%s])\n", p.name, p.version, source(p), p.arch)
		}
		return 0
	}
	say("Need to get %s of archives.\nAfter this operation, %s of additional disk space will be used.\n", aptSize(download), aptSize(size))
	if !o.yes && len(extra) > 0 && !c.aptConfirm() {
		return 1
	}
	begin := time.Now()
	for i, p := range list {
		c.wait(20*time.Millisecond + min(time.Duration(p.size)*time.Second/25_000_000, 8*time.Second))
		if !c.alive() {
			return 130
		}
		say("Get:%d http://archive.ubuntu.com/ubuntu %s amd64 %s %s %s [%s]\n", i+1, p.suite, p.name, p.arch, p.version, aptSize(p.size))
	}
	if !o.terminal {
		c.printfErr("debconf: unable to initialize frontend: Dialog\ndebconf: (TERM is not set, so the dialog frontend is not usable.)\ndebconf: falling back to frontend: Readline\ndebconf: unable to initialize frontend: Readline\ndebconf: (This frontend requires a controlling tty.)\ndebconf: falling back to frontend: Teletype\ndpkg-preconfigure: unable to re-open stdin: \n")
	}
	seconds := int64(time.Since(begin).Seconds())
	say("Fetched %s in %ds (%s/s)\n", aptSize(download), seconds, aptSize(int64(float64(download)/max(time.Since(begin).Seconds(), 0.05))))
	if o.only {
		say("Download complete and in download only mode\n")
		return 0
	}
	out := c.out
	defer func() { c.out = out }()
	c.out = writerFunc(func(p []byte) (int, error) { say("%s", p); return len(p), nil })
	width := len(itoa(len(list) - 1))
	for i, p := range list {
		if !c.alive() {
			return 130
		}
		c.printf("Selecting previously unselected package %s.\n", p.full())
		number := ""
		if len(list) > 1 {
			number = fmt.Sprintf("%0*d-", width, i)
		}
		if i == 0 {
			c.databaseProgress()
		}
		c.printf("Preparing to unpack .../%s%s%s ...\n", map[bool]string{true: "archives/"}[len(list) == 1], number, p.file())
		c.printf("Unpacking %s (%s) ...\n", p.full(), p.version)
		c.wait(min(time.Duration(p.installed)*time.Second/200_000_000, 3*time.Second) + 15*time.Millisecond)
	}
	for _, p := range list {
		c.printf("Setting up %s (%s) ...\n", p.full(), p.version)
		c.addPackage(p)
		c.wait(10 * time.Millisecond)
	}
	c.printf("Processing triggers for man-db (2.12.0-4build2) ...\n")
	if slices.ContainsFunc(fresh, func(name string) bool { return strings.HasPrefix(name, "lib") }) {
		c.printf("Processing triggers for libc-bin (%s) ...\n", libcVersion())
	}
	c.wait(300 * time.Millisecond)
	if o.terminal {
		c.printf("%-160s\n%-160s\n\n", "Scanning processes...", "Scanning linux images...")
	} else {
		c.printfErr("debconf: unable to initialize frontend: Dialog\ndebconf: (TERM is not set, so the dialog frontend is not usable.)\ndebconf: falling back to frontend: Readline\ndebconf: unable to initialize frontend: Readline\ndebconf: (This frontend requires a controlling tty.)\ndebconf: falling back to frontend: Teletype\n\n")
	}
	c.printf("Running kernel seems to be up-to-date.\n\nNo services need to be restarted.\n\nNo containers need to be restarted.\n\nNo user sessions are running outdated binaries.\n\nNo VM guests are running outdated hypervisor (qemu) binaries on this host.\n")
	if name := "/var/log/apt/history.log"; true {
		var done []string
		for _, p := range list {
			done = append(done, fmt.Sprintf("%s:amd64 (%s%s)", p.name, p.version, map[bool]string{true: ", automatic"}[slices.Contains(extra, p.name)]))
		}
		const stamp = "2006-01-02  15:04:05"
		text := fmt.Sprintf("\nStart-Date: %s\nCommandline: %s %s\nInstall: %s\nEnd-Date: %s\n", begin.UTC().Format(stamp), o.tool, strings.Join(c.args[1:], " "), strings.Join(done, ", "), time.Now().UTC().Format(stamp))
		c.fs.Append(vfs.Cred{}, name, []byte(text), 0)
	}
	return 0
}

func libcVersion() string {
	for _, p := range packages() {
		if strings.TrimSuffix(p.name, ":amd64") == "libc-bin" {
			return p.version
		}
	}
	return "2.39-0ubuntu8"
}

func (c *call) databaseProgress() {
	c.printf("(Reading database ... ")
	for percent := 5; percent <= 100; percent += 5 {
		c.printf("\r(Reading database ... %d%%", percent)
	}
	c.printf("\r(Reading database ... %d files and directories currently installed.)\n", len(c.Host.base.packages)+9000)
}

// systemPrograms are installed in /usr/sbin.
var systemPrograms = strings.Fields("nginx apache2 apachectl a2ensite a2enmod mysqld mariadbd ifconfig route arp netstat iftop iotop nethogs hping3 arp-scan fping tcpdump tshark dockerd in.tftpd vsftpd proftpd smbd nmbd openvpn squid danted lshw hwinfo parted gdisk ipset lynis chkrootkit named haproxy postfix exim4 cron atd smartctl tor-instance-create fail2ban")

// addPackage puts the files of a package on the disk.
func (c *call) addPackage(p available) {
	now := time.Now()
	list := []string{"/.", "/usr", "/usr/bin", "/usr/share", "/usr/share/doc", "/usr/share/doc/" + p.name}
	own := func(kind vfs.Kind, perm uint16, size int64) vfs.Info {
		return vfs.Info{Kind: kind, Perm: perm, Size: size, ModTime: now.Add(-90 * 24 * time.Hour)}
	}
	c.fs.Put("/usr/share/doc/"+p.name, own(vfs.Dir, 0o755, 0), "")
	for _, file := range []string{"copyright", "changelog.Debian.gz"} {
		name := "/usr/share/doc/" + p.name + "/" + file
		c.Host.base.program(c.fs, name, own(vfs.File, 0o644, 1200+int64(len(p.name))*97))
		list = append(list, name)
	}
	for _, program := range p.commands[:min(len(p.commands), 60)] {
		dir := "/usr/bin/"
		if slices.Contains(systemPrograms, program) {
			dir = "/usr/sbin/"
		}
		if _, err := c.fs.Stat(vfs.Cred{}, dir+program, true); err == nil || strings.Contains(program, "/") {
			continue
		}
		extraPrograms.Store(string(programID(program)), program)
		c.Host.base.program(c.fs, dir+program, own(vfs.File, 0o755, max(14_648, p.installed/int64(len(p.commands))/2)))
		list = append(list, dir+program)
	}
	c.fs.Put("/var/lib/dpkg/info/"+p.full()+".list", vfs.Info{Perm: 0o644, ModTime: now}, strings.Join(list, "\n")+"\n")
	fs, size := c.fs, 0
	for _, name := range list[6:] {
		size += 34 + len(name)
	}
	c.fs.PutGenerated("/var/lib/dpkg/info/"+p.full()+".md5sums", vfs.Info{Perm: 0o644, ModTime: now, Size: int64(size)}, sync.OnceValue(func() []byte {
		var b bytes.Buffer
		for _, name := range list {
			if info, err := fs.Stat(vfs.Cred{}, name, false); err != nil || info.Kind != vfs.File {
				continue
			}
			if r, err := fs.Open(vfs.Cred{}, name); err == nil {
				h := newMD5()
				_, _ = io.Copy(h, io.LimitReader(r, 16<<20))
				fmt.Fprintf(&b, "%x  %s\n", h.Sum(nil), strings.TrimPrefix(name, "/"))
			}
		}
		return b.Bytes()
	}))
	entry := &debPackage{name: p.full(), version: p.version, arch: p.arch, size: strconv.FormatInt(p.installed/1024, 10), priority: "optional", summary: p.summary, section: p.section}
	c.setPackage(p.full(), entry)
	c.fs.Append(vfs.Cred{}, "/var/lib/dpkg/status", []byte(entry.control()), 0)
	c.fs.Append(vfs.Cred{}, "/var/log/dpkg.log", []byte(fmt.Sprintf("%s status installed %s:%s %s\n", now.UTC().Format("2006-01-02 15:04:05"), p.name, p.arch, p.version)), 0)
}

func (c *call) removePackage(p debPackage) {
	c.printf("Removing %s (%s) ...\n", p.name, p.version)
	files := strings.Split(c.read("/var/lib/dpkg/info/"+p.name+".list"), "\n")
	for _, file := range files {
		if info, err := c.fs.Stat(vfs.Cred{}, file, false); err == nil && info.Kind != vfs.Dir && !strings.HasPrefix(file, "/etc/") {
			c.fs.Remove(vfs.Cred{}, file, false, false)
		}
	}
	c.fs.Remove(vfs.Cred{}, "/var/lib/dpkg/info/"+p.name+".list", false, false)
	c.fs.Remove(vfs.Cred{}, "/var/lib/dpkg/info/"+p.name+".md5sums", false, false)
	c.setPackage(p.name, nil)
	c.wait(200 * time.Millisecond)
}

func (c *call) aptList(names []string, options map[string]bool) int {
	c.printf("Listing...")
	c.wait(300 * time.Millisecond)
	if c.toTTY(c.out) {
		c.printf(" Done")
	}
	c.printf("\n")
	if options["--upgradable"] || options["--upgradeable"] {
		return 0
	}
	wanted := func(name string) bool {
		return len(names) == 0 || slices.ContainsFunc(names, func(pat string) bool { return match(pat, name) })
	}
	have := map[string]bool{}
	for _, p := range c.installed() {
		name := strings.TrimSuffix(p.name, ":amd64")
		if have[name] = true; !wanted(name) {
			continue
		}
		suite := "noble"
		if strings.Contains(p.version, "ubuntu0") || strings.Contains(p.version, "24.04") {
			suite = "noble-updates"
		}
		mark := "installed,automatic"
		if strings.Contains(p.control(), "\nEssential: yes\n") {
			mark = "installed"
		}
		if _, added := findAvailable(name); added && p.section != "" {
			mark = "installed"
		}
		c.printf("%s/%s,now %s %s [%s]\n", name, suite, p.version, p.arch, mark)
	}
	if options["--installed"] {
		return 0
	}
	for line := range strings.SplitSeq(archive(), "\n") {
		if name, _, ok := strings.Cut(line, "\t"); ok && name != "=" && !have[name] && wanted(name) {
			p := parseAvailable(line)
			var suites []string
			for _, suite := range p.suites {
				suites = append(suites, strings.Split(suite, "/")[0])
			}
			c.printf("%s/%s %s %s\n", p.name, strings.Join(suites, ","), p.version, p.arch)
		}
		if !c.alive() {
			break
		}
	}
	return 0
}

func aptCache(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		c.replay(c.args[0])
		return 0
	}
	names := args[1:]
	status := 0
	switch args[0] {
	case "search":
		if len(names) == 0 {
			c.printfErr("E: You must give at least one search pattern\n")
			return 100
		}
		have := map[string]bool{}
		var words []*regexp.Regexp
		for _, word := range names {
			line, _ := extendedRegexp(word)
			rx, err := regexp.Compile("(?i)" + line)
			if err != nil {
				c.printfErr("E: Regex compilation error - Unmatched ( or \\(\n")
				return 100
			}
			words = append(words, rx)
		}
		show := func(name, summary, rest string) {
			for _, rx := range words {
				if !rx.MatchString(name) && !rx.MatchString(summary) {
					return
				}
			}
			if c.args[0] == "apt" {
				c.printf("%s\n  %s\n\n", rest, summary)
			} else {
				c.printf("%s - %s\n", name, summary)
			}
		}
		if c.args[0] == "apt" {
			c.printf("Sorting...\nFull Text Search...\n")
		}
		for _, p := range c.installed() {
			name := strings.TrimSuffix(p.name, ":amd64")
			have[name] = true
			show(name, p.summary, fmt.Sprintf("%s/noble,now %s %s [installed]", name, p.version, p.arch))
		}
		for line := range strings.SplitSeq(archive(), "\n") {
			if f := strings.Split(line, "\t"); len(f) == 9 && !have[f[0]] {
				show(f[0], f[8], fmt.Sprintf("%s/%s %s %s", f[0], strings.Split(f[2], "/")[0], f[1], f[3]))
			}
		}
		return 0
	case "show", "showpkg", "depends", "rdepends":
		for _, name := range names {
			if p, ok := c.findInstalled(name); ok {
				text := strings.Replace(p.control(), "Status: install ok installed\n", "", 1)
				io.WriteString(c.out, text)
				continue
			}
			p, ok := findAvailable(name)
			if !ok {
				if c.args[0] == "apt" {
					c.printfErr("N: Unable to locate package %s\nN: Unable to locate package %s\nE: No packages found\n", name, name)
				} else {
					c.printfErr("N: Unable to locate package %s\nE: No packages found\n", name)
				}
				status = 100
				continue
			}
			p.show(c, name)
		}
	case "policy":
		for _, name := range names {
			have, candidate, suites := "(none)", "", []string{"noble/main"}
			if p, ok := c.findInstalled(name); ok {
				have, candidate = p.version, p.version
			}
			if p, ok := findAvailable(name); ok {
				candidate, suites = p.version, p.suites
			}
			if candidate == "" {
				c.printfErr("N: Unable to locate package %s\n", name)
				continue
			}
			c.printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n", name, have, candidate)
			mark := "    "
			if have == candidate {
				mark = "*** "
			}
			c.printf(" %s%s 500\n", mark, candidate)
			for _, suite := range suites {
				host := "archive"
				if strings.Contains(suite, "-security") {
					host = "security"
				}
				c.printf("        500 http://%s.ubuntu.com/ubuntu %s amd64 Packages\n", host, suite)
			}
			if have == candidate {
				c.printf("        100 /var/lib/dpkg/status\n")
			}
		}
	case "stats":
		c.printf("Total package names: 121843 (3412 k)\nTotal package structures: 139284 (6128 k)\n")
	default:
		c.printfErr("E: Invalid operation %s\n", args[0])
		return 100
	}
	return status
}

func (p available) show(c *call, name string) {
	letter := p.name[:1]
	if strings.HasPrefix(p.name, "lib") && len(p.name) > 3 {
		letter = p.name[:4]
	}
	line, _ := archiveLine("=\t" + p.name)
	var needs []string
	if f := strings.Split(line, "\t"); len(f) > 2 {
		for _, need := range strings.Fields(f[2]) {
			if need != p.name {
				needs = append(needs, need)
			}
		}
	}
	depends := strings.Join(append([]string{"libc6 (>= 2.38)"}, needs...), ", ")
	component := path.Base(p.suite)
	section := p.section
	if component != "main" && !strings.Contains(section, "/") {
		section = component + "/" + section
	}
	if c.args[0] == "apt" {
		c.printf("Package: %s\nVersion: %s\nPriority: optional\nSection: %s\nOrigin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nBugs: https://bugs.launchpad.net/ubuntu/+filebug\nInstalled-Size: %s\nDepends: %s\nDownload-Size: %s\nAPT-Sources: http://archive.ubuntu.com/ubuntu %s amd64 Packages\nDescription: %s\n\n",
			p.name, p.version, section, aptSize(p.installed), depends, aptSize(p.size), p.suite, p.summary)
		return
	}
	hash := func(n int) string {
		text := ""
		for i := 0; len(text) < n; i++ {
			sum := keyedContent(p.file() + itoa(n+i))
			text += hex.EncodeToString(sum[:])
		}
		return text[:n]
	}
	c.printf("Package: %s\nArchitecture: %s\nVersion: %s\nPriority: optional\nSection: %s\nOrigin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nBugs: https://bugs.launchpad.net/ubuntu/+filebug\nInstalled-Size: %d\nDepends: %s\nFilename: pool/%s/%s/%s/%s\nSize: %d\nMD5sum: %s\nSHA1: %s\nSHA256: %s\nSHA512: %s\nDescription: %s\nDescription-md5: %s\n\n",
		p.name, p.arch, p.version, section, p.installed/1024, depends, component, letter, p.name, regexp.MustCompile(`[0-9]+%3a`).ReplaceAllString(p.file(), ""), p.size, hash(32), hash(40), hash(64), hash(128), p.summary, hash(33)[1:])
}

func aptMark(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		c.replay("apt-mark")
		return 0
	}
	switch args[0] {
	case "showhold":
	case "hold", "unhold", "auto", "manual":
		if c.user.UID != 0 {
			c.printfErr("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n")
			return 100
		}
		for _, name := range args[1:] {
			if _, ok := c.findInstalled(name); !ok {
				c.printfErr("E: Unable to locate package %s\nE: No packages found\n", name)
				return 100
			}
			c.printf("%s\n", map[string]string{"hold": name + " set on hold.", "unhold": "Canceled hold on " + name + ".", "auto": name + " set to automatically installed.", "manual": name + " set to manually installed."}[args[0]])
		}
	case "showmanual", "showauto":
		for _, p := range c.installed() {
			if required := p.priority == "required" || p.priority == "important"; required != (args[0] == "showauto") {
				c.printf("%s\n", strings.TrimSuffix(p.name, ":amd64"))
			}
		}
	default:
		c.printfErr("E: Invalid operation %s\n", args[0])
		return 100
	}
	return 0
}

func aptKey(c *call) int {
	c.printfErr("Warning: apt-key is deprecated. Manage keyring files in trusted.gpg.d instead (see apt-key(8)).\n")
	if len(c.args) > 1 && c.args[1] == "add" {
		if c.user.UID != 0 {
			c.printfErr("E: This command can only be used by root.\n")
			return 1
		}
		io.Copy(io.Discard, io.LimitReader(c.in, 1<<20))
		c.printf("OK\n")
	}
	return 0
}

func addRepository(c *call) int {
	if c.user.UID != 0 {
		c.printf("Error: must run as root\n")
		return 1
	}
	c.wait(time.Second)
	c.printfErr("Cannot add PPA: ''.\nERROR: '' user or team does not exist.\n")
	return 1
}

// programID is what the files of programs are recognised by.
func programID(name string) []byte {
	id := keyedContent("build " + name)
	return id[:20]
}

// commandNotFound is the handler that Ubuntu adds to interactive shells.
func (sh *Shell) commandNotFound(name string) {
	sh.status = 127
	if _, err := sh.fs.Stat(vfs.Cred{}, "/usr/lib/command-not-found", true); err != nil || strings.Contains(name, "/") {
		sh.errorf("%s: command not found", name)
		return
	}
	time.Sleep(time.Duration(30+randomInt(40)) * time.Millisecond)
	if strings.ContainsAny(name, "\t\n,") || len(name) > 100 {
		fmt.Fprintf(sh.err, "%s: command not found\n", name)
		return
	}
	sudo := ""
	if sh.user.UID != 0 {
		sudo = "sudo "
	}
	list := providers(name)
	if len(list) == 1 {
		fmt.Fprintf(sh.err, "Command '%s' not found, but can be installed with:\n%sapt install %s\n", name, sudo, list[0].name)
		return
	}
	if len(list) > 1 {
		width := 0
		for _, p := range list {
			width = max(width, len(p.name))
		}
		fmt.Fprintf(sh.err, "Command '%s' not found, but can be installed with:\n", name)
		for i, p := range list {
			fmt.Fprintf(sh.err, "%sapt install %-*s  # version %s%s\n", sudo, width, p.name, p.version, map[bool]string{true: ", or"}[i == 0])
		}
		return
	}
	type similar struct{ command, name, version string }
	var close []similar
	if len(name) > 1 {
		for line := range strings.SplitSeq(archive(), "\n") {
			f := strings.Split(line, "\t")
			if len(f) != 9 || f[6] == "" {
				continue
			}
			for command := range strings.SplitSeq(f[6], ",") {
				if near(name, command) {
					close = append(close, similar{command, f[0], f[1]})
				}
			}
		}
	}
	switch {
	case len(close) == 0:
		fmt.Fprintf(sh.err, "%s: command not found\n", name)
	case len(close) > 15:
		fmt.Fprintf(sh.err, "Command '%s' not found, but there are %d similar ones.\n", name, len(close))
	default:
		fmt.Fprintf(sh.err, "Command '%s' not found, did you mean:\n", name)
		for _, s := range close {
			fmt.Fprintf(sh.err, "  command '%s' from deb %s (%s)\n", s.command, s.name, s.version)
		}
		fmt.Fprintf(sh.err, "Try: %sapt install <deb name>\n", sudo)
	}
}

// near reports whether one letter makes the difference between two words.
func near(a, b string) bool {
	if a == b || len(a)-len(b) > 1 || len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	switch {
	case len(a) > len(b):
		return a[i+1:] == b[i:]
	case len(a) < len(b):
		return a[i:] == b[i+1:]
	}
	return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}

// screenWidth is that of the terminal.
func (c *call) screenWidth() int {
	if c.tty != nil {
		if width, _ := c.tty.size(); width > 0 {
			return width
		}
	}
	return 80
}
