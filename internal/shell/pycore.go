package shell

import (
	"encoding/binary"
	"iter"
	"maps"
	"math/big"
	"math/bits"
	"path"
	"slices"
	"strings"
	"time"
)

// Generators, classes, threads and forks of the Python interpreter.

// pyGenerator is a function that is interrupted while it yields. It runs in a
// coroutine and has a stack of frames of its own.
type pyGenerator struct {
	frame *pyFrame
	async bool
	run   func() // of a coroutine: all of it
	emit  func(any) bool
	pyStack
	running bool
	sent    any
	thrown  *pyObject
}

// pyClosed is the panic that ends a generator that nobody needs any more.
type pyClosed struct{}

const maxPyGenerators = 2000

// coroutine is iter.Pull for a function that may be left early.
func (p *python) coroutine(run func(emit func(any) bool)) (next func() (any, bool), stop func()) {
	if len(p.closers) > maxPyGenerators {
		p.raise("MemoryError", "")
	}
	next, stop = iter.Pull(func(yield func(any) bool) {
		defer func() {
			if e := recover(); e != nil {
				if _, closed := e.(pyClosed); !closed {
					panic(e)
				}
			}
		}()
		run(yield)
	})
	p.closers = append(p.closers, stop)
	return next, stop
}

// generate returns an iterator over what run yields.
func (p *python) generate(frame *pyFrame, run func()) *pyIter {
	p.alloc(pyFrameSize)
	g := &pyGenerator{frame: frame, pyStack: pyStack{frames: []*pyFrame{frame}}, run: run}
	frame.generator = g
	it := &pyIter{pyGenerator: g}
	var next func() (any, bool)
	it.pull = func() (any, bool) {
		if g.running {
			p.raise("ValueError", "generator already executing")
		}
		if next == nil {
			next, _ = p.coroutine(func(emit func(any) bool) { g.emit = emit; run() })
		}
		back := p.swap(&g.pyStack)
		defer func() { back() }()
		g.running = true
		defer func() { g.running = false }()
		v, more := next()
		back()
		back = func() {}
		p.start -= p.size(v, map[any]bool{}, 0) // it may be kept
		return v, more
	}
	return it
}

// swap makes the interpreter work with other frames until the returned
// function is called.
func (p *python) swap(s *pyStack) (back func()) {
	if len(p.stacks) > 500 {
		p.raise("RecursionError", "maximum recursion depth exceeded")
	}
	outer, below := pyStack{p.frames, p.nested, p.held, p.total - p.start}, p.below
	p.stacks = append(p.stacks, outer.frames)
	depth := len(p.stacks)
	p.below += outer.held + outer.pending
	p.frames, p.nested, p.held, p.start = s.frames, s.nested, s.held, p.total-s.pending
	return func() {
		*s = pyStack{p.frames, p.nested, p.held, p.total - p.start}
		p.frames, p.nested, p.held, p.start = outer.frames, outer.nested, outer.held, p.total-outer.pending
		p.below = below
		p.stacks = p.stacks[:depth-1]
	}
}

// pyStack is what the interpreter keeps for each generator and thread.
type pyStack struct {
	frames []*pyFrame
	nested int
	// See block.
	held, pending int64
}

// yield hands out a value and returns what the generator is sent.
func (p *python) yield(g *pyGenerator, v any) any {
	p.alloc(32)
	if !g.emit(v) {
		panic(pyClosed{})
	}
	if e := g.thrown; e != nil {
		g.thrown = nil
		p.throw(e)
	}
	sent := g.sent
	g.sent = nil
	return sent
}

// next returns the next item, if there is one.
func (p *python) next(it *pyIter) (any, bool) {
	p.tick()
	if it.at < len(it.items) {
		it.at++
		return it.items[it.at-1], true
	}
	if it.pull == nil {
		return nil, false
	}
	v, ok := it.pull()
	if !ok {
		it.pull = nil
	}
	return v, ok
}

func lazily(next func() (any, bool)) *pyIter { return &pyIter{pull: next} }

// iterator is the built-in function iter.
func (p *python) iterator(v any) *pyIter {
	switch o := v.(type) {
	case *pyIter:
		return o
	case *pyClass:
		if members, ok := o.attrs["  members"].(*pyList); ok {
			return &pyIter{items: members.items}
		}
		p.raise("TypeError", "'type' object is not iterable")
	case *pyRange:
		i, n := 0, o.len()
		return lazily(func() (any, bool) {
			if i++; i > n {
				return nil, false
			}
			return pyInt(o.from + (i-1)*o.step), true
		})
	case *pyObject:
		if lines, ok := o.attrs["  lines"].(func() (any, bool)); ok {
			return lazily(lines)
		}
		if m, ok := o.class.find("__iter__"); ok {
			result := p.call(m, []any{v}, nil)
			if it, ok := result.(*pyObject); ok {
				next, ok := it.class.find("__next__")
				if !ok {
					p.raise("TypeError", "iter() returned non-iterator of type '%s'", pyTypeName(result))
				}
				return lazily(func() (any, bool) { return p.untilStop(func() any { return p.call(next, []any{it}, nil) }) })
			}
			return p.iterator(result)
		}
		if m, ok := o.class.find("__getitem__"); ok {
			i := -1
			return lazily(func() (item any, ok bool) {
				defer p.unless("IndexError", func() { ok = false })()
				i++
				return p.call(m, []any{v, pyInt(i)}, nil), true
			})
		}
		if plain(v) == v {
			if o.class.native {
				panic(pyUnsupported{"iteration"})
			}
			p.raise("TypeError", "'%s' object is not iterable", o.class.name)
		}
	}
	return &pyIter{items: slices.Clone(p.items(v))}
}

// unless returns a function to defer that handles an exception of a class.
func (p *python) unless(class string, handle func()) func() {
	depth := len(p.frames)
	return func() {
		if e := recover(); e != nil {
			if raised, ok := e.(*pyRaise); !ok || !raised.value.class.isA(pyExceptions[class]) {
				panic(e)
			}
			p.frames = p.frames[:depth]
			handle()
		}
	}
}

func (p *python) untilStop(f func() any) (v any, ok bool) {
	defer p.unless("StopIteration", func() { v, ok = nil, false })()
	return f(), true
}

func (p *python) stopIteration(it *pyIter) {
	args := pyTuple{}
	var value any
	if it.pyGenerator != nil && it.frame.result != nil {
		value = it.frame.result
		args = pyTuple{value}
	}
	p.throw(&pyObject{class: pyExceptions["StopIteration"], attrs: map[string]any{"args": args, "value": value}})
}

func (p *python) iterMethod(it *pyIter, name string) func(args []any, kw pyKwargs) any {
	advance := func() any {
		v, ok := p.next(it)
		if !ok {
			p.stopIteration(it)
		}
		return v
	}
	switch name {
	case "__next__":
		return func([]any, pyKwargs) any { return advance() }
	case "__iter__":
		return func([]any, pyKwargs) any { return it }
	case "send":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if it.pyGenerator != nil {
				it.sent = args[0]
			}
			return advance()
		}
	case "throw":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			v := args[0]
			if class, ok := v.(*pyClass); ok {
				v = p.call(class, args[1:min(2, len(args))], nil)
			}
			if e, ok := v.(*pyObject); ok {
				if it.pyGenerator == nil || it.emit == nil || it.pull == nil {
					p.throw(e)
				}
				it.thrown = e
			}
			return advance()
		}
	case "close":
		return func([]any, pyKwargs) any {
			if it.pyGenerator != nil && it.emit != nil && it.pull != nil {
				func() {
					defer p.unless("BaseException", func() {})()
					it.thrown = &pyObject{class: pyExceptions["GeneratorExit"], attrs: map[string]any{"args": pyTuple{}}}
					p.next(it)
				}()
			}
			it.pull, it.items = nil, nil
			return nil
		}
	}
	return nil
}

// await runs a coroutine to its end.
func (p *python) await(v any) any {
	if it, ok := v.(*pyIter); ok && it.pyGenerator != nil && it.async {
		if it.run == nil {
			p.raise("RuntimeError", "cannot reuse already awaited coroutine")
		}
		run := it.run
		it.run = nil
		p.frames = append(p.frames, it.frame)
		run()
		p.frames = p.frames[:len(p.frames)-1]
		return it.frame.result
	}
	if o, ok := v.(*pyObject); ok {
		if m, ok := o.class.find("__await__"); ok {
			return p.call(m, []any{v}, nil)
		}
	}
	p.raise("TypeError", "object %s can't be used in 'await' expression", pyTypeName(v))
	return nil
}

func (p *python) with(manager any, body []*pyNode) (flow pyFlow) {
	depth, stacks := len(p.frames), len(p.stacks)
	leave := p.attr(manager, "__exit__")
	defer func() {
		e := recover()
		if e == nil {
			return
		}
		raised, ok := e.(*pyRaise)
		if !ok {
			if !pyFinal(e) {
				p.frames, p.stacks = p.frames[:depth], p.stacks[:stacks]
				p.call(leave, []any{nil, nil, nil}, nil)
			}
			panic(e)
		}
		p.frames, p.stacks = p.frames[:depth], p.stacks[:stacks]
		if !p.truth(p.call(leave, []any{raised.value.class, raised.value, nil}, nil)) {
			panic(e)
		}
		flow = pyNext
	}()
	flow = p.block(body)
	result := p.frame().result
	p.call(leave, []any{nil, nil, nil}, nil)
	p.frame().result = result
	return flow
}

// Classes.

type (
	pyStatic   struct{ f any } // staticmethod
	pyOfClass  struct{ f any } // classmethod
	pyProperty struct{ get, set any }
	pySuper    struct {
		after *pyClass
		self  any
	}
)

var pyNotImplemented = &pyObject{class: &pyClass{name: "NotImplementedType", native: true}, attrs: map[string]any{"  repr": "NotImplemented"}}

// pyBuiltinClasses stand for the built-in types among the bases of a class.
var pyBuiltinClasses = func() map[string]*pyClass {
	classes := map[string]*pyClass{}
	for name := range pyTypes {
		classes[name] = &pyClass{name: name, attrs: map[string]any{"  builtin": name}}
	}
	return classes
}()

// builtin returns the built-in type that a class is derived from.
func (c *pyClass) builtin() string {
	name, _ := c.find("  builtin")
	s, _ := name.(string)
	return s
}

func (c *pyClass) ancestors() []*pyClass {
	if c.mro != nil {
		return c.mro
	}
	list := []*pyClass{}
	for ; c != nil && len(list) < 100; c = c.base {
		list = append(list, c)
	}
	return list
}

func (p *python) classOf(n *pyNode) *pyClass {
	f := p.frame()
	var bases []any
	for i, base := range n.list {
		if n.names[i] == "" {
			bases = append(bases, p.eval(base))
		} else if v := p.eval(base); n.names[i] == "metaclass" {
			if class, ok := v.(*pyClass); ok && class.name != "ABCMeta" && class.name != "EnumMeta" {
				panic(pyUnsupported{"metaclass"})
			}
		}
	}
	class := &pyClass{name: n.name}
	inner := &pyFrame{vars: map[string]any{}, parent: f, globals: f.globals, name: n.name, line: n.line, file: f.file, class: class}
	p.frames = append(p.frames, inner)
	p.block(n.body)
	p.frames = p.frames[:len(p.frames)-1]
	p.derive(class, bases, inner.vars)
	if slots, ok := class.attrs["__slots__"]; ok {
		list := []any{slots}
		if _, one := slots.(string); !one {
			list = p.items(slots)
		}
		class.attrs["  slots"] = true
		for _, slot := range list {
			if name := p.string(slot); name == "__dict__" {
				delete(class.attrs, "  slots")
			} else if class.attrs[name] == nil {
				class.attrs[name] = p.native("member_descriptor", map[string]any{"  member": true, "__name__": name, "  repr": "<member '" + name + "' of '" + class.name + "' objects>"})
			}
		}
	}
	if _, enum := class.find("  enum"); enum {
		members := &pyList{}
		class.attrs["  members"] = members
		_, flag := class.find("  flag")
		last := 0
		for _, statement := range n.body {
			if statement.op != "=" || statement.list[0].op != "name" {
				continue
			}
			name := statement.list[0].name
			v := class.attrs[name]
			if o, ok := v.(*pyObject); ok && o.class.name == "auto" {
				if v = pyInt(last + 1); flag && last > 0 {
					v = pyInt(1 << bits.Len(uint(last)))
				}
				if class.builtin() == "str" {
					v = strings.ToLower(name)
				}
			}
			if strings.HasPrefix(name, "_") {
				continue
			}
			if i, ok := pyInteger(v); ok && i.IsInt64() {
				last = int(i.Int64())
			}
			member := &pyObject{class: class, attrs: map[string]any{"name": name, "value": v, "_name_": name, "_value_": v}}
			if class.builtin() != "" {
				member.attrs["  value"] = v
			}
			class.attrs[name] = member
			members.items = append(members.items, member)
		}
	}
	if hook, ok := class.find("__init_subclass__"); ok && class.attrs["__init_subclass__"] == nil {
		p.call(p.bind(hook, nil, class), nil, nil)
	}
	return class
}

// derive fills in a new class.
func (p *python) derive(class *pyClass, bases []any, attrs map[string]any) {
	p.alloc(512)
	class.attrs = attrs
	class.module, _ = p.frame().globals["__name__"].(string)
	var all []*pyClass
	for _, base := range bases {
		switch base := base.(type) {
		case *pyClass:
			if base.native {
				panic(pyUnsupported{"base class"})
			}
			if class.base == nil {
				class.base = base
			}
			all = append(all, base.ancestors()...)
		case *pyBuiltin:
			builtin := pyBuiltinClasses[base.name]
			if builtin == nil {
				panic(pyUnsupported{"base class"})
			}
			all = append(all, builtin)
		default:
			p.raise("TypeError", "metaclass conflict: the metaclass of a derived class must be a (non-strict) subclass of the metaclasses of all its bases")
		}
	}
	class.mro = []*pyClass{class}
	for i, c := range all {
		if !slices.Contains(all[i+1:], c) {
			class.mro = append(class.mro, c)
		}
	}
}

// fields lists the annotated names in a class body.
func (n *pyNode) fields() []string {
	var names []string
	for _, statement := range n.body {
		if statement.op == "annotate" && statement.a.op == "name" {
			names = append(names, statement.a.name)
		}
	}
	return names
}

// enumMember looks up a member by its value.
func (p *python) enumMember(class *pyClass, args []any) (any, bool) {
	members, ok := class.attrs["  members"].(*pyList)
	if !ok || len(args) != 1 {
		return nil, false
	}
	if o, ok := args[0].(*pyObject); ok && o.class == class {
		return o, true
	}
	for _, m := range members.items {
		if p.equal(m.(*pyObject).attrs["value"], args[0]) {
			return m, true
		}
	}
	if _, flag := class.find("  flag"); flag {
		if i, ok := pyInteger(args[0]); ok && i.IsInt64() {
			var names []string
			rest := i.Int64()
			for _, m := range members.items {
				if bit, ok := pyInteger(m.(*pyObject).attrs["value"]); ok && bit.IsInt64() && bit.Int64() != 0 && i.Int64()&bit.Int64() == bit.Int64() {
					names = append(names, m.(*pyObject).attrs["name"].(string))
					rest &^= bit.Int64()
				}
			}
			if rest == 0 {
				o := &pyObject{class: class, attrs: map[string]any{"name": nil, "value": i, "_name_": nil, "_value_": i}}
				if len(names) > 0 {
					o.attrs["name"] = strings.Join(names, "|")
				}
				if class.builtin() != "" {
					o.attrs["  value"] = i
				}
				return o, true
			}
		}
	}
	p.calling = &pyBuiltin{name: "C", module: "enum"}
	p.raise("ValueError", "%s is not a valid %s", p.repr(args[0]), class.name)
	return nil, false
}

func (p *python) emptyValue(builtin string) any {
	switch builtin {
	case "dict":
		return &pyDict{}
	case "set", "frozenset":
		return &pyDict{set: true}
	case "list":
		return &pyList{}
	}
	return nil
}

func (p *python) mustBuiltin(name string) any {
	v, _ := p.builtin(name)
	return v
}

// bind returns an attribute of a class as an object sees it.
func (p *python) bind(v any, o any, class *pyClass) any {
	switch v := v.(type) {
	case *pyFunc:
		if o != nil {
			return &pyMethod{o, v}
		}
	case *pyStatic:
		return v.f
	case *pyOfClass:
		if f, ok := v.f.(*pyFunc); ok {
			return &pyMethod{class, f}
		}
		return v.f
	case *pyProperty:
		if o != nil {
			if v.get == nil {
				p.raise("AttributeError", "unreadable attribute")
			}
			return p.call(v.get, []any{o}, nil)
		}
	case *pyObject:
		if get, ok := v.class.find("__get__"); ok {
			return p.call(get, []any{v, o, class}, nil)
		}
	}
	return v
}

func (p *python) setAttr(o *pyObject, name string, v any) {
	if own, ok := o.class.find(name); ok {
		if property, ok := own.(*pyProperty); ok {
			if property.set == nil {
				p.raise("AttributeError", "property '%s' of '%s' object has no setter", name, o.class.name)
			}
			p.call(property.set, []any{o, v}, nil)
			return
		}
	} else if o.class.slotted() {
		p.noAttribute(o, name, "'%s' object has no attribute '%s'", o.class.name, name)
	}
	if hook, ok := o.class.find("__setattr__"); ok {
		p.call(hook, []any{o, name, v}, nil)
		return
	}
	p.alloc(64)
	if _, ok := o.attrs[name]; !ok {
		o.order = append(o.order, name)
	}
	o.attrs[name] = v
}

// slotted tells whether __slots__ keeps objects from having other attributes.
func (c *pyClass) slotted() bool {
	for _, class := range c.ancestors() {
		if class.attrs["  slots"] == nil && class.name != "object" {
			return false
		}
	}
	return c.attrs["  slots"] != nil
}

func (p *python) setOwn(o *pyObject, name string, v any) {
	if _, ok := o.attrs[name]; !ok {
		o.order = append(o.order, name)
	}
	p.alloc(64)
	o.attrs[name] = v
}

// attributes returns the attribute __dict__ of an object.
func (p *python) attributes(o *pyObject) *pyDict {
	d := &pyDict{}
	for _, name := range o.order {
		if v, ok := o.attrs[name]; ok {
			p.put(d, name, v)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(o.attrs)) {
		if _, ok := p.get(d, name); !ok && !strings.HasPrefix(name, " ") {
			p.put(d, name, o.attrs[name])
		}
	}
	return d
}

// super finds the class whose method is running, and its object.
func (p *python) super(args []any) any {
	if len(args) >= 2 {
		if class, ok := args[0].(*pyClass); ok {
			return &pySuper{class, args[1]}
		}
	}
	for f := p.frame(); f != nil; f = f.parent {
		if f.function != nil && f.function.owner != nil && len(f.function.params) > 0 {
			return &pySuper{f.function.owner, f.vars[f.function.params[0].name]}
		}
	}
	p.raise("RuntimeError", "super(): no arguments")
	return nil
}

func (p *python) superAttr(s *pySuper, name string) any {
	class, isClass := s.self.(*pyClass)
	var object any
	if !isClass {
		o, ok := s.self.(*pyObject)
		if !ok {
			p.raise("TypeError", "super(type, obj): obj must be an instance or subtype of type")
		}
		class, object = o.class, o
	}
	line := class.ancestors()
	after := slices.Index(line, s.after) + 1
	if s.after == pyObjectClass {
		after = len(line)
	}
	for _, c := range line[after:] {
		if v, ok := c.attrs[name]; ok {
			return p.bind(v, object, class)
		}
	}
	builtin := func(f func(args []any, kw pyKwargs) any) any { return &pyBuiltin{name: name, call: f} }
	o, _ := object.(*pyObject)
	switch name {
	case "__init__":
		return builtin(func(args []any, kw pyKwargs) any {
			if o.class.isA(pyExceptions["BaseException"]) {
				o.attrs["args"] = pyTuple(args)
			} else if name := o.class.builtin(); name != "" && len(args)+len(kw) > 0 {
				o.attrs["  value"] = p.call(p.mustBuiltin(name), args, kw)
			}
			return nil
		})
	case "__new__":
		return builtin(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			made := &pyObject{class: args[0].(*pyClass), attrs: map[string]any{}}
			if name := made.class.builtin(); name != "" {
				made.attrs["  value"] = p.call(p.mustBuiltin(name), args[1:], kw)
			}
			return made
		})
	case "__setattr__":
		return builtin(func(args []any, _ pyKwargs) any { p.need(args, 2); p.setOwn(o, p.string(args[0]), args[1]); return nil })
	case "__init_subclass__":
		return builtin(func([]any, pyKwargs) any { return nil })
	}
	if o != nil {
		if v := plain(o); v != any(o) {
			return p.attr(v, name)
		}
	}
	if f := p.dunder(object, name); f != nil {
		return builtin(f)
	}
	p.raise("AttributeError", "'super' object has no attribute '%s'", name)
	return nil
}

var pyOverloads = map[string][2]string{"+": {"__add__", "__radd__"}, "-": {"__sub__", "__rsub__"}, "*": {"__mul__", "__rmul__"}, "/": {"__truediv__", "__rtruediv__"}, "//": {"__floordiv__", "__rfloordiv__"},
	"%": {"__mod__", "__rmod__"}, "**": {"__pow__", "__rpow__"}, "&": {"__and__", "__rand__"}, "|": {"__or__", "__ror__"}, "^": {"__xor__", "__rxor__"}, "<<": {"__lshift__", "__rlshift__"}, ">>": {"__rshift__", "__rrshift__"},
	"@": {"__matmul__", "__rmatmul__"}, "<": {"__lt__", "__gt__"}, ">": {"__gt__", "__lt__"}, "<=": {"__le__", "__ge__"}, ">=": {"__ge__", "__le__"}}

// overloaded lets the class of an operand compute the result.
func (p *python) overloaded(op string, a, b any) (any, bool) {
	names := pyOverloads[op]
	for i, pair := range [][2]any{{a, b}, {b, a}} {
		if o, ok := pair[0].(*pyObject); ok {
			if m, ok := o.class.find(names[i]); ok {
				if v := p.call(m, []any{pair[0], pair[1]}, nil); v != any(pyNotImplemented) {
					return v, true
				}
			}
		}
	}
	return nil, false
}

func (p *python) richCompare(op string, a, b any) (any, bool) {
	if op != "<" && op != ">" && op != "<=" && op != ">=" {
		return nil, false
	}
	return p.overloaded(op, a, b)
}

// operand returns the value behind an object of a derived class.
func operand(v any) any {
	if o, ok := v.(*pyObject); ok {
		if value := plain(o); value != any(o) {
			return value
		}
	}
	if a, ok := v.(*pyArray); ok {
		return pyBytes(a.data)
	}
	return v
}

func (p *python) subset(op string, a, b *pyDict) bool {
	if op[0] == '>' {
		a, b = b, a
	}
	for _, key := range a.keys {
		if _, ok := p.get(b, key); !ok {
			return false
		}
	}
	return len(op) == 2 || len(a.keys) < len(b.keys)
}

// keywordOrder returns the names of the keyword arguments as they were given.
func (p *python) keywordOrder(kw pyKwargs) []string {
	if len(kw) == 0 {
		return nil
	}
	known := 0
	for _, name := range p.given {
		if _, ok := kw[name]; ok {
			known++
		}
	}
	if known == len(kw) {
		return p.given
	}
	names := make([]string, 0, len(kw))
	for name := range kw {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// dunder returns a method with a special name that every value has.
func (p *python) dunder(o any, name string) func(args []any, kw pyKwargs) any {
	unary := func(f func() any) func(args []any, kw pyKwargs) any { return func([]any, pyKwargs) any { return f() } }
	with := func(f func(v any) any) func(args []any, kw pyKwargs) any {
		return func(args []any, _ pyKwargs) any { p.need(args, 1); return f(args[0]) }
	}
	builtin := func(name string) any { return p.call(p.mustBuiltin(name), []any{o}, nil) }
	switch name {
	case "__str__":
		return unary(func() any { return p.str(o) })
	case "__repr__":
		return unary(func() any { return p.repr(o) })
	case "__len__", "__hash__", "__int__", "__float__", "__bool__", "__abs__":
		return unary(func() any { return builtin(strings.Trim(name, "_")) })
	case "__iter__":
		return unary(func() any { return p.iterator(o) })
	case "__contains__":
		return with(func(v any) any { return p.contains(o, v) })
	case "__getitem__":
		return with(func(v any) any { return p.index(o, v) })
	case "__eq__":
		return with(func(v any) any { return p.equal(o, v) })
	case "__ne__":
		return with(func(v any) any { return !p.equal(o, v) })
	case "__setitem__":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			switch o := o.(type) {
			case *pyDict:
				p.put(o, args[0], args[1])
			case *pyList:
				o.items[p.position(args[0], len(o.items), "list assignment")] = args[1]
			}
			return nil
		}
	case "__delitem__":
		return with(func(v any) any {
			if d, ok := o.(*pyDict); ok {
				if _, ok := p.pop(d, v); !ok {
					p.throwKey(v)
				}
			}
			return nil
		})
	case "__getattribute__":
		return with(func(v any) any { return p.attr(o, p.string(v)) })
	case "__setattr__":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			if o, ok := o.(*pyObject); ok {
				p.setOwn(o, p.string(args[0]), args[1])
			}
			return nil
		}
	case "__sizeof__":
		return unary(func() any { return pyInt(28) })
	case "__dir__":
		return unary(func() any { return builtin("dir") })
	}
	for op, names := range pyOverloads {
		if names[0] == name {
			return with(func(v any) any {
				if len(op) <= 2 && strings.Contains("<>=", op[:1]) && op != "<<" && op != ">>" {
					return p.compare(op, o, v)
				}
				return p.binary(op, o, v)
			})
		}
	}
	return nil
}

func (p *python) assignSlice(o any, where *pyNode, v any) {
	var bounds [3]any
	for i, b := range where.list {
		if b != nil {
			bounds[i] = p.eval(b)
		}
	}
	size := 0
	switch o := plain(o).(type) {
	case *pyList:
		size = len(o.items)
	case pyBytes:
		size = len(o)
	default:
		p.raise("TypeError", "'%s' object does not support item assignment", pyTypeName(o))
	}
	at := p.items(p.slice(&pyRange{0, size, 1}, bounds))
	from, to := size, size
	if bounds[0] != nil {
		if from = p.int(bounds[0]); from < 0 {
			from += size
		}
		from = min(max(from, 0), size)
	} else {
		from = 0
	}
	to = from + len(at)
	items := slices.Clone(p.items(v))
	p.alloc(len(items) * 32)
	if array, ok := o.(*pyArray); ok {
		data := make([]byte, len(items))
		for i, item := range items {
			data[i] = byte(p.int(item))
		}
		array.data = slices.Concat(array.data[:from], data, array.data[to:])
		return
	}
	l := plain(o).(*pyList)
	if bounds[2] == nil || p.int(bounds[2]) == 1 {
		l.items = slices.Concat(l.items[:from], items, l.items[to:])
		return
	}
	if len(items) == 0 && len(at) > 0 { // del
		var rest []any
		for i, item := range l.items {
			if !slices.ContainsFunc(at, func(j any) bool { return p.int(j) == i }) {
				rest = append(rest, item)
			}
		}
		l.items = rest
		return
	}
	if len(items) != len(at) {
		p.raise("ValueError", "attempt to assign sequence of size %d to extended slice of size %d", len(items), len(at))
	}
	for i, j := range at {
		l.items[p.int(j)] = items[i]
	}
}

// Structural pattern matching.

// matching reports whether "match" starts a statement here.
func (p *pyParser) matching() bool {
	nest := 0
	for _, t := range p.tokens[p.at+1:] {
		switch {
		case t.kind == '\n' || t.kind == 0:
			return false
		case t.kind != 'o':
		case strings.Contains("([{", t.text):
			nest++
		case strings.Contains(")]}", t.text):
			nest--
		case t.text == "=" && nest == 0:
			return false
		case t.text == ":" && nest == 0:
			return true
		}
	}
	return false
}

func (p *pyParser) pattern(open bool) *pyNode {
	defer p.enter()()
	n := p.node("or")
	for {
		n.list = append(n.list, p.closedPattern())
		if !p.accept("|") {
			break
		}
	}
	if len(n.list) == 1 {
		n = n.list[0]
	}
	if p.accept("as") {
		n = &pyNode{op: "as", line: n.line, a: n, name: p.ident()}
	}
	if open && p.is(",") {
		n = &pyNode{op: "sequence", line: n.line, list: []*pyNode{n}}
		for p.accept(",") && !p.is(":", "if") {
			n.list = append(n.list, p.pattern(false))
		}
	}
	return n
}

func (p *pyParser) closedPattern() *pyNode {
	n := p.node("value")
	sequence := func(end string) *pyNode {
		n.op = "sequence"
		for !p.is(end) {
			n.list = append(n.list, p.pattern(false))
			if !p.accept(",") {
				if end == ")" && len(n.list) == 1 {
					n = n.list[0]
				}
				break
			}
		}
		p.expect(end)
		return n
	}
	switch {
	case p.accept("*"):
		n.op, n.name = "star", p.ident()
		return n
	case p.accept("("):
		return sequence(")")
	case p.accept("["):
		return sequence("]")
	case p.accept("{"):
		n.op = "mapping"
		for !p.is("}") {
			if p.accept("**") {
				n.name = p.ident()
			} else {
				key := p.unary()
				p.expect(":")
				n.list = append(n.list, key, p.pattern(false))
			}
			if !p.accept(",") {
				break
			}
		}
		p.expect("}")
		return n
	}
	t := p.peek()
	if t.kind != 'n' || pyKeywords[t.text] {
		n.a = p.binary(7)
		return n
	}
	name := p.dotted()
	class := &pyNode{op: "name", line: n.line}
	for i, part := range strings.Split(name, ".") {
		if i == 0 {
			class.name = part
		} else {
			class = &pyNode{op: "attr", line: n.line, a: class, name: part}
		}
	}
	switch {
	case p.accept("("):
		n.op, n.a = "class", class
		for !p.is(")") {
			how := ""
			if p.tokens[p.at+1].text == "=" {
				how = p.ident()
				p.next()
			}
			n.names, n.list = append(n.names, how), append(n.list, p.pattern(false))
			if !p.accept(",") {
				break
			}
		}
		p.expect(")")
	case class.op == "attr":
		n.a = class
	default:
		n.op, n.name = "capture", name
	}
	return n
}

func (p *python) matches(n *pyNode, v any) bool {
	p.tick()
	switch n.op {
	case "value":
		return p.equal(v, p.eval(n.a))
	case "capture":
		if n.name != "_" {
			p.set(n.name, v)
		}
		return true
	case "as":
		if p.matches(n.a, v) {
			p.set(n.name, v)
			return true
		}
	case "or":
		return slices.ContainsFunc(n.list, func(option *pyNode) bool { return p.matches(option, v) })
	case "sequence":
		var items []any
		switch list := plain(v).(type) {
		case *pyList:
			items = list.items
		case pyTuple:
			items = list
		default:
			return false
		}
		star := slices.IndexFunc(n.list, func(n *pyNode) bool { return n.op == "star" })
		if star < 0 && len(items) != len(n.list) || star >= 0 && len(items) < len(n.list)-1 {
			return false
		}
		if star >= 0 {
			rest := len(items) - len(n.list) + 1
			if name := n.list[star].name; name != "_" {
				p.set(name, &pyList{slices.Clone(items[star : star+rest])})
			}
			items = slices.Concat(items[:star], []any{nil}, items[star+rest:])
		}
		for i, part := range n.list {
			if i != star && !p.matches(part, items[i]) {
				return false
			}
		}
		return true
	case "mapping":
		d, ok := plain(v).(*pyDict)
		if !ok {
			return false
		}
		rest := &pyDict{}
		p.update(rest, d)
		for i := 0; i < len(n.list); i += 2 {
			key := p.eval(n.list[i])
			item, ok := p.get(d, key)
			if !ok || !p.matches(n.list[i+1], item) {
				return false
			}
			p.pop(rest, key)
		}
		if n.name != "" {
			p.set(n.name, rest)
		}
		return true
	case "class":
		class := p.eval(n.a)
		if !p.truth(p.call(p.mustBuiltin("isinstance"), []any{v, class}, nil)) {
			return false
		}
		for i, part := range n.list {
			name := n.names[i]
			if name == "" {
				if _, builtin := class.(*pyBuiltin); builtin {
					if !p.matches(part, v) {
						return false
					}
					continue
				}
				names := p.items(p.attr(class, "__match_args__"))
				if i >= len(names) {
					return false
				}
				name = p.str(names[i])
			}
			if !p.hasAttr(v, name) || !p.matches(part, p.attr(v, name)) {
				return false
			}
		}
		return true
	}
	return false
}

// Threads run until they wait for something, then another one goes on.

type (
	pyThread struct {
		name          string
		daemon, ended bool
		running       bool
		next          func() (any, bool)
		emit          func(any) bool
		pyStack
		depth  int // of the stacks while it runs
		ready  func() bool
		wake   time.Time
		object any
	}
	pyThreads struct {
		list    []*pyThread
		current *pyThread
		count   int
	}
)

func (p *python) startThread(name string, daemon bool, run func(), object any) *pyThread {
	if p.alloc(pyFrameSize * 4); len(p.threads.list) > 1000 {
		p.raise("RuntimeError", "can't start new thread")
	}
	t := &pyThread{name: name, daemon: daemon, object: object, ready: func() bool { return true }}
	t.frames = []*pyFrame{{vars: map[string]any{}, globals: p.globals, name: "run", file: "<threading>"}}
	t.next, _ = p.coroutine(func(emit func(any) bool) {
		t.emit = emit
		defer func() {
			if raised, ok := recover().(*pyRaise); ok && raised.value.class.name != "SystemExit" {
				p.complain("Exception in thread " + t.name + ":\n")
				p.traceback(raised)
			}
		}()
		run()
	})
	p.threads.list = append(p.threads.list, t)
	p.step(t)
	return t
}

// step lets a thread go on for a while.
func (p *python) step(t *pyThread) {
	before := p.threads.current
	p.threads.current, t.running = t, true
	back := p.swap(&t.pyStack)
	t.depth = len(p.stacks)
	defer func() {
		back()
		p.threads.current, t.running = before, false
	}()
	if _, more := t.next(); !more {
		t.ended = true
		p.threads.list = slices.DeleteFunc(p.threads.list, func(other *pyThread) bool { return other == t })
	}
}

// pause waits until something is ready or a time has come, while other
// threads run. It reports whether it is ready. A zero time never comes.
func (p *python) pause(ready func() bool, until time.Time) bool {
	due := func(until time.Time) bool { return !until.IsZero() && !time.Now().Before(until) }
	if t := p.threads.current; t != nil && len(p.stacks) == t.depth {
		if !ready() && !due(until) {
			t.ready, t.wake = ready, until
			if !t.emit(nil) {
				panic(pyClosed{})
			}
		}
		return ready()
	}
	for !ready() {
		if due(until) {
			return false
		}
		wake, progress := until, false
		for _, t := range slices.Clone(p.threads.list) {
			if t.running || t.ended {
				continue
			}
			if t.ready() || due(t.wake) {
				p.step(t)
				progress = true
			} else if !t.wake.IsZero() && (wake.IsZero() || t.wake.Before(wake)) {
				wake = t.wake
			}
		}
		if progress {
			p.tick()
			continue
		}
		if p.c.toTTY(p.c.out) {
			p.flush()
		}
		d := time.Hour
		if !wake.IsZero() {
			d = time.Until(wake)
		}
		p.wait(d)
	}
	return true
}

// wait lets time pass.
func (p *python) wait(d time.Duration) {
	p.awaits = true
	defer func() { p.awaits = false }()
	p.rest(d)
}

// poke ends the current wait, from any goroutine.
func (p *python) poke() {
	select {
	case p.woken <- struct{}{}:
	default:
	}
}

func (p *python) joinThreads() {
	p.pause(func() bool {
		return !slices.ContainsFunc(p.threads.list, func(t *pyThread) bool { return !t.daemon && !t.running })
	}, time.Time{})
}

// forks imitates fork, which returns twice. The script goes on as the child.
// At its end, the script runs once more for the parent, without any effect
// until the same fork, and with what it was told by the outside before.
type (
	forks struct {
		answers  []int
		used     int
		journal  []any
		at       int
		children []forkedChild
		pending  []forks
		buffer   []byte // not written yet at the fork
		budget   time.Duration
		pipes    []*connection // that all processes share
		piped    int           // how many of them this one has opened
	}
	forkedChild struct{ pid, status int }
	detached    struct{} // panic of a child that keeps running
)

const maxForks = 12

func (f *forks) replaying() bool { return f.used < len(f.answers) }

// child reports whether this is not the first process.
func (f *forks) child() bool { return f.used > 0 && f.answers[f.used-1] == 0 }

// fork returns 0 in the child. The parent has to run next.
func (f *forks) fork(pid int, buffer []byte) int {
	if f.replaying() {
		f.used++
		return f.answers[f.used-1]
	}
	if len(f.pending) >= maxForks || len(f.answers) >= maxForks {
		return -1
	}
	parent := *f
	parent.answers = append(slices.Clone(f.answers), pid)
	parent.used, parent.at, parent.piped, parent.pending = 0, 0, 0, nil
	parent.journal, parent.buffer = slices.Clone(f.journal), slices.Clone(buffer)
	parent.children = append(slices.Clone(f.children), forkedChild{pid: pid})
	f.pending = append(f.pending, parent)
	f.answers = append(slices.Clone(f.answers), 0)
	f.used++
	f.children = nil
	f.budget = 4 * time.Second
	return 0
}

// next returns what is to run after a process has ended.
func (f *forks) next(status int) (parent forks, ok bool) {
	if len(f.pending) == 0 {
		return forks{}, false
	}
	parent = f.pending[len(f.pending)-1]
	parent.pending = f.pending[:len(f.pending)-1]
	parent.children[len(parent.children)-1].status = status
	return parent, true
}

// spend ends a child that would hold up its parent.
func (f *forks) spend(d time.Duration) {
	if len(f.pending) > 0 && !f.replaying() {
		if f.budget -= d; f.budget < 0 {
			panic(detached{})
		}
	}
}

// recorded returns what do does, or what it returned before the fork.
func (f *forks) recorded(do func() any) any {
	if f.replaying() && f.at < len(f.journal) {
		f.at++
		return f.journal[f.at-1]
	}
	v := do()
	if !f.replaying() {
		f.journal = append(f.journal, v)
		f.at = len(f.journal)
	}
	return v
}

// importOwn imports a module that is a file next to the script.
func (p *python) importOwn(name string) *pyModule {
	if m := p.modules[name]; m != nil {
		return m
	}
	dirs := []string{p.c.cwd}
	if i := strings.LastIndexByte(p.script, '/'); i >= 0 {
		dirs = []string{p.script[:i+1]}
	}
	if m := p.modules["sys"]; m != nil {
		if l, ok := m.attrs["path"].(*pyList); ok {
			dirs = nil
			for i, dir := range l.items {
				if s, ok := dir.(string); ok && (i == 0 || !strings.HasPrefix(s, "/usr/")) {
					dirs = append(dirs, s)
				}
			}
		}
	}
	for part := range strings.SplitSeq(p.c.vars["PYTHONPATH"].String(), ":") {
		if part != "" {
			dirs = append(dirs, part)
		}
	}
	for _, dir := range dirs {
		file := strings.TrimSuffix(p.c.abs(cmpOr(dir, ".")), "/") + "/" + strings.ReplaceAll(name, ".", "/")
		for _, suffix := range []string{"/__init__.py", ".py"} {
			if src, err := p.c.readFile(file + suffix); err == nil {
				return p.load(name, file+suffix, src)
			}
		}
	}
	return nil
}

// load runs the source of a module.
func (p *python) load(name, file, src string) *pyModule {
	if len(p.stacks)+len(p.frames) > 200 {
		p.raise("RecursionError", "maximum recursion depth exceeded")
	}
	m := &pyModule{name: name, attrs: map[string]any{"__name__": name, "__file__": file, "__doc__": nil}, file: file}
	p.modules[name] = m
	body := p.parse(func() []*pyNode { return pyParse(src) })
	p.frames = append(p.frames, &pyFrame{vars: m.attrs, globals: m.attrs, name: "<module>", file: file})
	p.block(body)
	p.frames = p.frames[:len(p.frames)-1]
	p.cache(file, src)
	return m
}

// cache leaves the file that speeds up the next import.
func (p *python) cache(file, src string) {
	info, err := p.c.fs.Stat(p.c.cred(), file, true)
	if err != nil || p.c.vars["PYTHONDONTWRITEBYTECODE"].String() != "" {
		return
	}
	dir := path.Dir(file) + "/__pycache__"
	_ = p.c.fs.Mkdir(p.c.cred(), dir, 0o777&^p.c.umask)
	b := []byte("\xcb\x0d\x0d\x0a\x00\x00\x00\x00")
	b = binary.LittleEndian.AppendUint32(b, uint32(info.ModTime.Unix()))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(src)))
	b = append(b, "\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xf3\x0a\x00\x00\x00\x97\x00d\x00\x84\x00Z\x00y\x01"...)
	seen := map[string]bool{}
	for _, token := range pyTokens(src) {
		if text := token.text; (token.kind == 'n' && !pyKeywords[text] || token.kind == 's') && len(text) < 256 && !seen[text] {
			seen[text] = true
			b = append(append(b, '\xda', byte(len(text))), text...)
		}
	}
	b = append(append(append(b, '\xfa', byte(len(file))), file...), "\xfa\x08<module>r\x09\x00\x00\x00\x01\x00\x00\x00s\x08\x00\x00\x00\xf0\x03\x01\x01\x01\xdb\x00\x14r\x08\x00\x00\x00"...)
	_ = p.c.save(strings.TrimSuffix(dir+"/"+path.Base(file), ".py")+".cpython-312.pyc", b)
}

func pyBool(v bool) *big.Int { return pyInt(boolInt(v)) }
