package shell

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

func (sh *Shell) setVar(name string, v expand.Variable) error {
	size := len(v.Str)
	for _, item := range v.List {
		size += len(item) + 16
	}
	for key, item := range v.Map {
		size += len(key) + len(item) + 32
	}
	if _, exists := sh.vars[name]; size > maxValue || !exists && len(sh.vars) >= maxVars || size > 1024 && sh.Host.memoryTaken() > shortMemory {
		return errors.New("cannot allocate memory")
	}
	sh.vars[name] = v
	return nil
}

// setString assigns to a variable the way builtins such as read do. It
// reports whether that was allowed.
func (sh *Shell) setString(name, value string) bool {
	if at := strings.IndexByte(name, '['); at > 0 && strings.HasSuffix(name, "]") {
		target, v := sh.resolve(name[:at])
		if v.Kind == expand.Associative {
			return sh.store(target, setKey(v, name[at+1:len(name)-1], sh.transform(target, value)))
		}
		i, ok := sh.integer(name[at+1 : len(name)-1])
		if !ok {
			return false
		}
		if v, ok = setElement(v, i, sh.transform(target, value)); !ok {
			sh.errorf("%s: bad array subscript", name)
			return false
		}
		return sh.store(target, v)
	}
	name, v := sh.resolve(name)
	value = sh.transform(name, value)
	switch v.Kind {
	case expand.Indexed:
		v, _ = setElement(v, 0, value)
	case expand.Associative:
		v = setKey(v, "0", value)
	default:
		v.Kind, v.Str, v.List = expand.String, value, nil
	}
	return sh.store(name, v)
}

func (sh *Shell) setList(name string, list []string) bool {
	name, v := sh.resolve(name)
	v.Kind, v.Str, v.List, v.Indexes, v.Map = expand.Indexed, "", list, nil, nil
	return sh.store(name, v)
}

// store changes a variable, unless it is read-only.
func (sh *Shell) store(name string, v expand.Variable) bool {
	if v.ReadOnly || sh.isReadOnly(name) {
		sh.errorf("%s: readonly variable", name)
		sh.status = 1
		return false
	}
	v.Set = true
	if sh.opts['a'] {
		v.Exported = true
	}
	if err := sh.setVar(name, v); err != nil {
		sh.errorf("%s: %s", name, err)
		sh.status = 1
		return false
	}
	return true
}

func (sh *Shell) isReadOnly(name string) bool {
	switch name {
	case "BASHOPTS", "BASH_VERSINFO", "EUID", "PPID", "SHELLOPTS", "UID":
		return true
	}
	return sh.vars[name].ReadOnly
}

// resolve follows references made with "declare -n".
func (sh *Shell) resolve(name string) (string, expand.Variable) {
	v := sh.vars[name]
	for range 10 {
		if v.Kind != expand.NameRef || v.Str == "" {
			break
		}
		name = v.Str
		v = sh.vars[name]
	}
	return name, v
}

// transform applies the attributes of a variable to a new value.
func (sh *Shell) transform(name, value string) string {
	for _, attr := range sh.attrs[name] {
		switch attr {
		case 'i':
			n, _ := sh.integer(value)
			value = itoa(n)
		case 'l':
			value = strings.ToLower(value)
		case 'u':
			value = strings.ToUpper(value)
		}
	}
	return value
}

// setElement returns an indexed array with one element changed. A negative
// index counts from the end.
func setElement(v expand.Variable, i int, value string) (expand.Variable, bool) {
	list, indexes := slices.Clone(v.List), slices.Clone(v.Indexes)
	if v.Kind == expand.String && v.Set {
		list = []string{v.Str}
	}
	if i < 0 {
		end := len(list)
		if indexes != nil && len(indexes) > 0 {
			end = indexes[len(indexes)-1] + 1
		}
		if i += end; i < 0 {
			return v, false
		}
	}
	v.Kind, v.Str = expand.Indexed, ""
	if indexes == nil && i <= len(list) {
		if i == len(list) {
			list = append(list, value)
		} else {
			list[i] = value
		}
		v.List = list
		return v, true
	}
	if indexes == nil {
		indexes = make([]int, len(list))
		for j := range indexes {
			indexes[j] = j
		}
	}
	at, found := slices.BinarySearch(indexes, i)
	if found {
		list[at] = value
	} else {
		list, indexes = slices.Insert(list, at, value), slices.Insert(indexes, at, i)
	}
	v.List, v.Indexes = list, indexes
	return v, true
}

func unsetElement(v expand.Variable, i int) expand.Variable {
	indexes := slices.Clone(v.Indexes)
	if indexes == nil {
		indexes = make([]int, len(v.List))
		for j := range indexes {
			indexes[j] = j
		}
	}
	if i < 0 && len(indexes) > 0 {
		i += indexes[len(indexes)-1] + 1
	}
	if at, found := slices.BinarySearch(indexes, i); found {
		v.List = slices.Delete(slices.Clone(v.List), at, at+1)
		v.Indexes = slices.Delete(indexes, at, at+1)
	}
	return v
}

func setKey(v expand.Variable, key, value string) expand.Variable {
	m := maps.Clone(v.Map)
	if m == nil {
		m = map[string]string{}
	}
	m[key] = value
	v.Kind, v.Str, v.Map = expand.Associative, "", m
	return v
}

func element(v expand.Variable, i int) string {
	if v.Indexes != nil {
		at, found := slices.BinarySearch(v.Indexes, i)
		if !found {
			return ""
		}
		return v.List[at]
	}
	if v.Kind == expand.String && i == 0 {
		return v.Str
	}
	if i < 0 {
		i += len(v.List)
	}
	if i < 0 || i >= len(v.List) {
		return ""
	}
	return v.List[i]
}

// bucket is where bash's hash tables, which have 1024, keep a name. It
// decides the order of the environment and of associative arrays.
func bucket(name string) uint32 {
	h := uint32(2166136261)
	for i := range len(name) {
		h *= 16777619
		h ^= uint32(name[i])
	}
	return h & 1023
}

func hashOrder(names []string) []string {
	slices.SortStableFunc(names, func(a, b string) int {
		if x, y := bucket(a), bucket(b); x != y {
			return int(x) - int(y)
		}
		return strings.Compare(b, a)
	})
	return names
}

func (sh *Shell) export(name, value string) {
	v := sh.vars[name]
	v.Set, v.Kind, v.Str, v.List, v.Exported = true, expand.String, value, nil, true
	sh.setVar(name, v)
}

// value expands what is assigned to a variable.
func (sh *Shell) value(word *syntax.Word) (string, bool) {
	if word == nil {
		return "", true
	}
	value, err := expand.AssignValue(sh.config(), sh.orderKeys(word))
	if err != nil {
		return "", sh.expandError(err, word)
	}
	return value, sh.flow == flowNone
}

// key returns the subscript of an associative array.
func (sh *Shell) key(index syntax.ArithmExpr) (string, bool) {
	if word, ok := index.(*syntax.Word); ok {
		return sh.literal(word)
	}
	return sh.nodeText(index), true
}

// assign changes a variable. An error ends the command line.
func (sh *Shell) assign(a *syntax.Assign, export bool) bool {
	if a.Name == nil {
		return true
	}
	name, old := sh.resolve(a.Name.Value)
	if old.ReadOnly || sh.isReadOnly(name) {
		sh.errorf("%s: readonly variable", name)
		if !sh.dash {
			sh.status, sh.flow = 1, flowInterrupt
		}
		return false
	}
	v := old
	v.Exported = old.Exported || export
	switch {
	case a.Array != nil:
		return sh.assignArray(name, v, a)
	case a.Index != nil && v.Kind == expand.Associative:
		key, ok := sh.key(a.Index)
		if !ok {
			return false
		}
		value, ok := sh.value(a.Value)
		if !ok {
			return false
		}
		if a.Append {
			value = v.Map[key] + value
		}
		v = setKey(v, key, sh.transform(name, value))
	case a.Index != nil:
		i := sh.arithm(a.Index)
		if sh.flow != flowNone {
			return false
		}
		value, ok := sh.value(a.Value)
		if !ok {
			return false
		}
		if a.Append {
			value = sh.concat(name, element(v, i), value)
		}
		if v, ok = setElement(v, i, sh.transform(name, value)); !ok {
			sh.errorf("%s[%d]: bad array subscript", name, i)
			sh.status, sh.flow = 1, flowInterrupt
			return false
		}
	default:
		value, ok := sh.value(a.Value)
		if !ok {
			return false
		}
		if a.Append {
			previous := v.String()
			if v.Kind == expand.Associative {
				previous = v.Map["0"]
			}
			value = sh.concat(name, previous, value)
		}
		value = sh.transform(name, value)
		switch v.Kind {
		case expand.Indexed:
			v, _ = setElement(v, 0, value)
		case expand.Associative:
			v = setKey(v, "0", value)
		default:
			v.Kind, v.Str, v.List = expand.String, value, nil
		}
	}
	v.Set = true
	if sh.opts['a'] {
		v.Exported = true
	}
	if name == "PATH" {
		sh.hashed = nil
	}
	if err := sh.setVar(name, v); err != nil {
		sh.errorf("%s: %s", name, err)
		sh.status = 1
	}
	return true
}

// concat is what += does: it adds integers and joins strings.
func (sh *Shell) concat(name, old, value string) string {
	if !strings.Contains(sh.attrs[name], "i") {
		return old + value
	}
	a, _ := sh.integer(old)
	b, _ := sh.integer(value)
	return itoa(a + b)
}

func (sh *Shell) assignArray(name string, v expand.Variable, a *syntax.Assign) bool {
	if !a.Append {
		v.Str, v.List, v.Indexes, v.Map = "", nil, nil, nil
		if v.Kind != expand.Associative {
			v.Kind = expand.Indexed
		}
	}
	v.Set = true
	if v.Kind == expand.Associative {
		if v.Map == nil {
			v.Map = map[string]string{}
		}
		key, pending := "", false
		for _, elem := range a.Array.Elems {
			if elem.Index != nil {
				key, ok := sh.key(elem.Index)
				if !ok {
					return false
				}
				value, ok := sh.value(elem.Value)
				if !ok {
					return false
				}
				v = setKey(v, key, sh.transform(name, value))
				continue
			}
			value, ok := sh.literal(elem.Value) // key and value in turn
			if !ok {
				return false
			}
			if pending = !pending; pending {
				key = value
				v = setKey(v, key, "")
			} else {
				v = setKey(v, key, sh.transform(name, value))
			}
		}
	} else {
		if v.Kind == expand.String {
			v, _ = setElement(v, 0, v.Str)
		}
		v.Kind = expand.Indexed
		next := len(v.List)
		if len(v.Indexes) > 0 {
			next = v.Indexes[len(v.Indexes)-1] + 1
		}
		if v.Indexes == nil {
			v.List = slices.Clone(v.List)
		}
		for _, elem := range a.Array.Elems {
			if elem.Index != nil {
				next = sh.arithm(elem.Index)
				if sh.flow != flowNone {
					return false
				}
				value, ok := sh.value(elem.Value)
				if !ok {
					return false
				}
				if v, ok = setElement(v, next, sh.transform(name, value)); !ok {
					return false
				}
				next++
				continue
			}
			if elem.Value == nil {
				continue
			}
			items, ok := sh.fields([]*syntax.Word{elem.Value})
			if !ok {
				return false
			}
			if len(items)+len(v.List) > maxValue/16 {
				sh.errorf("%s: cannot allocate memory", name)
				sh.status = 1
				return true
			}
			for _, item := range items {
				item = sh.transform(name, item)
				if v.Indexes == nil && next == len(v.List) {
					v.List = append(v.List, item)
				} else {
					v, _ = setElement(v, next, item)
				}
				next++
			}
		}
	}
	if err := sh.setVar(name, v); err != nil {
		sh.errorf("%s: %s", name, err)
		sh.status = 1
	}
	return true
}

// makeLocal hides a variable until the function returns.
func (sh *Shell) makeLocal(name string) {
	scope := sh.scopes[len(sh.scopes)-1]
	if _, done := scope.saved[name]; done {
		return
	}
	v, set := sh.vars[name]
	scope.saved[name] = savedVar{v, sh.attrs[name], set}
	delete(sh.vars, name)
	delete(sh.attrs, name)
	if v.Exported {
		sh.vars[name] = expand.Variable{Exported: true}
	}
}

// declare runs declare, typeset, local, export, readonly and nameref.
func (sh *Shell) declare(cmd *syntax.DeclClause) {
	sh.status = 0
	command := cmd.Variant.Value
	if command == "local" && len(sh.scopes) == 0 {
		sh.errorf("local: can only be used in a function")
		sh.status = 1
		return
	}
	on, off := "", ""
	var names []*syntax.Assign
	add := func(text string) bool {
		if len(text) > 1 && (text[0] == '-' || text[0] == '+') && len(names) == 0 {
			if text == "--" {
				return true
			}
			if at := strings.IndexFunc(text[1:], func(r rune) bool { return !strings.ContainsRune("aAfFgiIlnrtuxp", r) }); at >= 0 {
				sh.errorf("%s: -%c: invalid option\n%s", command, text[1+at], builtinUsage(command))
				sh.status = 2
				return false
			}
			if text[0] == '-' {
				on += text[1:]
			} else {
				off += text[1:]
			}
			return true
		}
		name, value, assigned := strings.Cut(text, "=")
		name, adding := strings.CutSuffix(name, "+")
		var index syntax.ArithmExpr
		if at := strings.IndexByte(name, '['); at > 0 && strings.HasSuffix(name, "]") {
			index = &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: name[at+1 : len(name)-1]}}}
			name = name[:at]
		}
		if !syntax.ValidName(name) {
			if strings.Contains(on, "f") || strings.Contains(on, "F") {
				names = append(names, &syntax.Assign{Name: &syntax.Lit{Value: name}, Naked: true})
				return true
			}
			sh.errorf("%s: `%s': not a valid identifier", command, text)
			sh.status = 1
			return true
		}
		a := &syntax.Assign{Name: &syntax.Lit{Value: name}, Naked: !assigned, Append: adding, Index: index}
		if assigned {
			a.Value = &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: value}}}
		}
		names = append(names, a)
		return true
	}
	for _, a := range cmd.Args {
		if a.Name != nil {
			names = append(names, a)
			continue
		}
		words, ok := sh.fields([]*syntax.Word{a.Value})
		if !ok {
			return
		}
		for _, text := range words {
			if !add(text) {
				return
			}
		}
	}
	has := func(flag string) bool { return strings.Contains(on, flag) }

	if has("f") || has("F") {
		sh.declareFunctions(names, has("F"))
		return
	}
	if len(names) == 0 && (has("p") || on == "" || command == "export" || command == "readonly" || strings.Trim(on, "xraAilun") == "") {
		sh.listVariables(command, on)
		return
	}
	if has("p") && command != "export" && command != "readonly" {
		for _, a := range names {
			v, ok := sh.vars[a.Name.Value]
			if special := (environ{sh}).Get(a.Name.Value); !ok && special.IsSet() {
				v, ok = special, true
			}
			if !ok && (a.Name.Value == "FUNCNAME" || a.Name.Value == "DIRSTACK") {
				fmt.Fprintln(sh.out, "declare -a "+a.Name.Value)
				continue
			}
			if !ok {
				sh.errorf("%s: %s: not found", command, a.Name.Value)
				sh.status = 1
				continue
			}
			fmt.Fprintln(sh.out, sh.declaration(a.Name.Value, v))
		}
		return
	}
	local := command == "local" || len(sh.scopes) > 0 && command != "export" && command != "readonly" && !has("g")
	for _, a := range names {
		name := a.Name.Value
		if command == "export" && has("n") {
			v := sh.vars[name]
			v.Exported = false
			sh.vars[name] = v
			if a.Naked {
				continue
			}
		}
		if local {
			sh.makeLocal(name)
		}
		v, exists := sh.vars[name]
		if has("n") && command != "export" {
			target, ok := sh.value(a.Value)
			if !ok {
				return
			}
			sh.vars[name] = expand.Variable{Set: true, Kind: expand.NameRef, Str: target}
			continue
		}
		if strings.Contains(off, "n") {
			if v.Kind == expand.NameRef {
				v.Kind = expand.String
			}
			sh.vars[name] = v
		}
		attrs := sh.attrs[name]
		for _, flag := range "ilu" {
			if has(string(flag)) && !strings.ContainsRune(attrs, flag) {
				attrs += string(flag)
			}
			if strings.ContainsRune(off, flag) {
				attrs = strings.ReplaceAll(attrs, string(flag), "")
			}
		}
		if attrs != sh.attrs[name] {
			sh.attrs[name] = attrs
		}
		switch {
		case has("A") && v.Kind != expand.Associative:
			if v.Kind == expand.Indexed {
				sh.errorf("%s: %s: cannot convert indexed to associative array", command, name)
				sh.status = 1
				continue
			}
			v.Kind, v.Map = expand.Associative, map[string]string{}
			if v.Set {
				v.Map["0"] = v.Str
			}
			v.Str = ""
			sh.setVar(name, v)
			exists = true
		case has("a") && v.Kind != expand.Indexed:
			v.Kind = expand.Indexed
			if v.Set {
				v.List = []string{v.Str}
			}
			v.Str = ""
			sh.setVar(name, v)
			exists = true
		}
		if !a.Naked || a.Array != nil {
			if !sh.assign(a, false) {
				return
			}
		} else if !exists && (command == "local" || local || attrs != "" || has("r") || has("x") || command == "export" || command == "readonly") {
			sh.setVar(name, expand.Variable{})
		}
		real := name
		if !local {
			real, _ = sh.resolve(name)
		}
		v, exists = sh.vars[real]
		if !exists {
			continue
		}
		v.Exported = v.Exported && !strings.Contains(off, "x") || has("x") || command == "export" && !has("n")
		if has("r") || command == "readonly" {
			v.ReadOnly = true
		} else if strings.Contains(off, "r") && v.ReadOnly {
			sh.errorf("%s: %s: readonly variable", command, name)
			sh.status = 1
			continue
		}
		sh.vars[real] = v
	}
	if sh.opts['x'] && !sh.dash {
		words := []string{command}
		for _, a := range cmd.Args {
			switch {
			case a.Name == nil || a.Naked || a.Array != nil:
				words = append(words, sh.nodeText(a))
			default:
				words = append(words, quote(a.Name.Value+"="+sh.vars[a.Name.Value].Str))
			}
		}
		sh.trace(strings.Join(words, " "))
		for _, a := range cmd.Args {
			if a.Name != nil && !a.Naked && a.Array == nil && (command == "export" || command == "readonly") {
				sh.trace(sh.traced(a))
			}
		}
	}
	if sh.flow == flowNone && sh.status != 1 && sh.status != 2 {
		sh.status = 0
	}
}

func (sh *Shell) declareFunctions(names []*syntax.Assign, short bool) {
	list := slices.Sorted(maps.Keys(sh.funcs))
	if len(names) > 0 {
		list = nil
		for _, a := range names {
			if sh.funcs[a.Name.Value] == nil {
				sh.status = 1
				continue
			}
			list = append(list, a.Name.Value)
		}
	}
	for _, name := range list {
		switch {
		case !short:
			fmt.Fprint(sh.out, sh.functionText(name))
		case len(names) > 0:
			fmt.Fprintln(sh.out, name)
		default:
			fmt.Fprintf(sh.out, "declare -f %s\n", name)
		}
	}
}

// doubleQuote writes a value the way "declare -p" does.
func doubleQuote(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 127 }) {
		return quoteAlways(s)
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(s) + `"`
}

// flags returns the attributes of a variable for "declare -p".
func (sh *Shell) flags(name string, v expand.Variable) string {
	flags := ""
	switch v.Kind {
	case expand.Indexed:
		flags = "a"
	case expand.Associative:
		flags = "A"
	case expand.NameRef:
		flags = "n"
	}
	attrs := sh.attrs[name]
	for _, f := range []struct {
		on   bool
		flag string
	}{{strings.Contains(attrs, "i"), "i"}, {v.ReadOnly || sh.isReadOnly(name), "r"}, {v.Exported, "x"}, {strings.Contains(attrs, "l"), "l"}, {strings.Contains(attrs, "u"), "u"}} {
		if f.on {
			flags += f.flag
		}
	}
	return flags
}

func (sh *Shell) declaration(name string, v expand.Variable) string {
	flags := cmpOr(sh.flags(name, v), "-")
	text := "declare -" + flags + " " + name
	if !v.Set {
		return text
	}
	switch v.Kind {
	case expand.Indexed, expand.Associative:
		return text + "=" + arrayText(v)
	}
	return text + "=" + doubleQuote(v.Str)
}

func arrayText(v expand.Variable) string {
	var items []string
	if v.Kind == expand.Associative {
		for _, key := range hashOrder(slices.Collect(maps.Keys(v.Map))) {
			name := key
			if !plainWord.MatchString(key) {
				name = doubleQuote(key)
			}
			items = append(items, "["+name+"]="+doubleQuote(v.Map[key]))
		}
		if len(items) > 0 {
			items = append(items, "") // bash leaves a space at the end
		}
	} else {
		for i, item := range v.List {
			if v.Indexes != nil {
				i = v.Indexes[i]
			}
			items = append(items, "["+itoa(i)+"]="+doubleQuote(item))
		}
	}
	return "(" + strings.Join(items, " ") + ")"
}

func (sh *Shell) listVariables(command, flags string) {
	want := strings.ReplaceAll(flags, "p", "")
	switch command {
	case "export":
		want = "x"
	case "readonly":
		want = "r"
	}
	names := slices.Collect(maps.Keys(sh.vars))
	if want == "" || want == "r" || want == "a" || want == "i" {
		for _, name := range specialVars {
			if _, ok := sh.vars[name]; !ok && (environ{sh}).Get(name).IsSet() {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	if command == "declare" && flags == "" || command == "typeset" && flags == "" {
		set(&call{Shell: sh, args: []string{"set"}})
		return
	}
	for _, name := range names {
		v, ok := sh.vars[name]
		if !ok {
			v = environ{sh}.Get(name)
		}
		if want == "" || strings.ContainsAny(sh.flags(name, v), want) {
			fmt.Fprintln(sh.out, sh.declaration(name, v))
		}
	}
}

// exported lists the environment in bash's order.
func (sh *Shell) exported() []string {
	var names []string
	for name, v := range sh.vars {
		if v.Exported && v.Set {
			names = append(names, name)
		}
	}
	return hashOrder(names)
}

// specialVars are those that "set" shows besides the assigned ones.
var specialVars = []string{"BASH", "BASHOPTS", "BASH_ALIASES", "BASH_ARGC", "BASH_ARGV", "BASH_CMDS", "BASH_EXECUTION_STRING", "BASH_LINENO", "BASH_LOADABLES_PATH", "BASH_SOURCE", "BASH_VERSINFO", "BASH_VERSION",
	"COLUMNS", "DIRSTACK", "EUID", "GROUPS", "HOSTNAME", "HOSTTYPE", "LINES", "MACHTYPE", "OPTERR", "OPTIND", "OSTYPE", "PIPESTATUS", "PPID", "PS4", "SHELLOPTS", "TERM", "UID"}

const loadablesPath = "/usr/local/lib/bash:/usr/lib/bash:/opt/local/lib/bash:/usr/pkg/lib/bash:/opt/pkg/lib/bash:."

// environ gives the expander access to variables.
type environ struct{ sh *Shell }

func (e environ) Get(name string) expand.Variable {
	sh := e.sh
	str := func(s string) expand.Variable {
		return expand.Variable{Set: true, Kind: expand.String, Str: s}
	}
	list := func(items ...string) expand.Variable {
		return expand.Variable{Set: true, Kind: expand.Indexed, List: items}
	}
	if user, found := strings.CutPrefix(name, "HOME "); found {
		for _, u := range sh.users() {
			if u.Name == user {
				return str(u.Home)
			}
		}
		// Must be set, or the library asks the real system for this user.
		return str("~" + user)
	}
	if rest, found := strings.CutPrefix(name, "QUOTED "); found {
		op, name, _ := strings.Cut(rest, " ")
		return sh.quoted(op, name)
	}
	if array, found := strings.CutPrefix(name, "KEYS "); found {
		_, v := sh.resolve(array)
		return list(hashOrder(slices.Collect(maps.Keys(v.Map)))...)
	}
	if array, found := strings.CutPrefix(name, "VALUES "); found {
		_, v := sh.resolve(array)
		items := hashOrder(slices.Collect(maps.Keys(v.Map)))
		for i, key := range items {
			items[i] = v.Map[key]
		}
		return list(items...)
	}
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		n, err := strconv.Atoi(name)
		switch {
		case err != nil:
		case n == 0:
			return str(sh.name)
		case n <= len(sh.params):
			return str(sh.params[n-1])
		}
		return expand.Variable{}
	}
	if sh.dash && !strings.ContainsAny(name, "@*#?$!-") && name != "PPID" {
		_, v := sh.resolve(name)
		return v
	}
	if len(sh.dropped) > 0 && slices.Contains(sh.dropped, name) {
		_, v := sh.resolve(name)
		return v
	}
	switch name {
	case "@", "*":
		return expand.Variable{Set: true, Kind: expand.Indexed, List: sh.params}
	case "#":
		return str(itoa(len(sh.params)))
	case "?":
		return str(itoa(sh.status))
	case "$":
		return str(itoa(sh.pid))
	case "BASHPID":
		return str(itoa(sh.proc.pid))
	case "!":
		if sh.lastJob == 0 {
			return expand.Variable{}
		}
		return str(itoa(sh.lastJob))
	case "-":
		return str(sh.flagText())
	case "_":
		return str(sh.lastArg)
	case "PPID":
		return str(itoa(sh.parent))
	case "UID", "EUID":
		return str(itoa(sh.user.UID))
	case "LINENO", "LINE NO":
		return str(itoa(max(sh.line, 1)))
	case "BASH_SUBSHELL":
		return str(itoa(sh.subshells))
	case "BASHOPTS":
		return str(sh.shoptList())
	case "SHELLOPTS":
		return str(sh.optionList())
	case "BASH_VERSINFO":
		return expand.Variable{Set: true, Kind: expand.Indexed, ReadOnly: true, List: []string{"5", "2", "21", "1", "release", "x86_64-pc-linux-gnu"}}
	case "PIPESTATUS":
		if sh.pipeStatus == nil {
			return list(itoa(sh.status))
		}
		return list(sh.pipeStatus...)
	case "FUNCNAME", "BASH_LINENO", "BASH_SOURCE":
		names, lines, files := []string{}, []string{}, []string{}
		function := false
		for _, f := range slices.Backward(sh.frames) {
			names, lines, files = append(names, f.name), append(lines, itoa(f.line)), append(files, f.file)
			function = function || f.name != "source"
		}
		if script := sh.scriptFile(); script != "" {
			names, lines, files = append(names, "main"), append(lines, "0"), append(files, script)
		}
		switch {
		case name == "FUNCNAME" && !function:
			return expand.Variable{Kind: expand.Indexed}
		case name == "FUNCNAME":
			return list(names...)
		case name == "BASH_SOURCE":
			return list(files...)
		}
		return list(lines...)
	case "GROUPS":
		groups := []string{itoa(sh.user.GID)}
		for _, gid := range sh.memberships(sh.user) {
			groups = append(groups, itoa(gid))
		}
		return list(groups...)
	case "DIRSTACK":
		return list(sh.dirStack()...)
	case "RANDOM":
		return str(itoa(randomInt(32768)))
	case "SRANDOM":
		return str(itoa(randomInt(1 << 32)))
	case "SECONDS":
		return str(itoa(int(time.Since(sh.began).Seconds())))
	case "EPOCHSECONDS":
		return str(strconv.FormatInt(time.Now().Unix(), 10))
	case "EPOCHREALTIME":
		return str(fmt.Sprintf("%.6f", float64(time.Now().UnixMicro())/1e6))
	case "BASH_EXECUTION_STRING":
		if sh.command0 == "" {
			return expand.Variable{}
		}
		return str(sh.command0)
	case "BASH_COMMAND":
		if sh.trapping > 0 || sh.statement == nil {
			return str(sh.trapped)
		}
		return str(sh.commandText(sh.statement))
	case "BASH_ALIASES", "BASH_CMDS":
		m := map[string]string{}
		if name == "BASH_ALIASES" {
			m = sh.aliases
		}
		return expand.Variable{Set: true, Kind: expand.Associative, Map: m}
	case "BASH_ARGC", "BASH_ARGV":
		return list()
	}
	if v, ok := sh.vars[name]; ok {
		return v
	}
	switch name {
	case "HOSTNAME":
		return str(sh.hostname())
	case "HOSTTYPE":
		return str("x86_64")
	case "OSTYPE":
		return str("linux-gnu")
	case "MACHTYPE":
		return str("x86_64-pc-linux-gnu")
	case "BASH":
		return str("/usr/bin/bash")
	case "BASH_VERSION":
		return str("5.2.21(1)-release")
	case "BASH_LOADABLES_PATH":
		return str(loadablesPath)
	case "PS4":
		return str("+ ")
	case "OPTIND", "OPTERR":
		return str("1")
	case "TERM":
		if sh.tty == nil {
			return str("dumb")
		}
	case "COLUMNS", "LINES":
		if sh.tty != nil && sh.interactive {
			width, height := sh.tty.size()
			if name == "LINES" {
				width = height
			}
			return str(itoa(width))
		}
	}
	return expand.Variable{}
}

func (e environ) Each(f func(string, expand.Variable) bool) {
	for name, v := range e.sh.vars {
		if !f(name, v) {
			return
		}
	}
	for _, name := range specialVars {
		if v := e.Get(name); v.IsSet() && !f(name, v) {
			return
		}
	}
}

func (e environ) Set(name string, v expand.Variable) error {
	old := e.sh.vars[name]
	if old.ReadOnly || e.sh.isReadOnly(name) {
		return errors.New(name + ": readonly variable")
	}
	if !v.IsSet() {
		delete(e.sh.vars, name)
		return nil
	}
	v.Exported = v.Exported || old.Exported
	return e.sh.setVar(name, v)
}
