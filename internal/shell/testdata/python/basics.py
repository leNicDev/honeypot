import sys, os
print("hello", 1, 2.5, None, True, sep="|", end="!\n")
x = 10
y = x // 3, x % 3, -x // 3, -x % 3, x / 4, 2 ** 100, 2 ** -1, 7.5 // 2, -7.5 % 2
print(y)
print(1e100, 1e16, 123456789.123, 1e-5, 0.1 + 0.2, float("inf"), 5.0, 1.5e300 * 1)
s = "Hello, World"
print(s[0], s[-1], s[1:5], s[::-1], s[::2], s[-5:-1], s.upper(), s.lower(), s.swapcase(), s.find("o"), s.rfind("o"), s.count("l"))
print(s.split(", "), "a b  c".split(), "a,b,c".split(",", 1), "a,b,c".rsplit(",", 1), " x ".strip() + "|", "x".center(5, "*"), "7".zfill(3), "-7".zfill(4))
print("%s %d %5.2f %x %-5s| %05d %r %%" % ("a", 5, 3.14159, 255, "b", 42, "q'"), "%(a)s" % {"a": 1})
print("{} {1}".replace("{1}", "{}").format(1, 2), "{0}{1}{0}".format("a", "b"), "{x:>5}|{y:<5}|{z:^5}".format(x=1, y=2, z=3), "{:,}".format(1234567), "{:.3f}".format(2 / 3), "{:08b}".format(37), "{:#x}".format(255))
print(f"{x} {x!r} {s!r:>20} {x:05d} {x + 1 = } {'nested'} {x:{y[0]}} {{}} {3.0} {1e10:.2e} {0.5:.1%}")
print([1, "a", (1,), (), [], {}, {1: 2, "b": [3]}, {5}, b"a\x00\xff'", "it's", 'q"\'\n\t\\\x01é'])
lst = [3, 1, 2]
lst.append(5); lst.insert(0, 9); lst.extend([7, 8]); lst.remove(3)
print(lst, lst.pop(), lst.pop(0), sorted(lst, reverse=True), lst.index(5), len(lst), 5 in lst, 6 not in lst, sum(lst), min(lst), max(lst))
lst.sort(key=lambda v: -v); print(lst, lst[1:], lst + [1], lst * 2)
d = {"a": 1}; d["b"] = 2; d.update({"c": 3}); d.setdefault("d", 4); del d["a"]
print(d, list(d), list(d.items()), d.get("zz"), d.get("zz", 0), "b" in d, d.pop("b"), len(d), {**d, "e": 5})
a, (b, *c), e = 1, (2, 3, 4), 5
print(a, b, c, e)
print([i * j for i in range(4) if i % 2 for j in range(3)], {i: i * i for i in range(3)}, {i % 2 for i in range(5)}, sum(i for i in range(101)), list(range(10, 0, -3)), range(3))
for i in range(5):
    if i == 1: continue
    if i == 3: break
    print(i, end=" ")
else:
    print("never")
print()
i = 0
while True:
    i += 1
    if i > 3:
        break
else:
    print("never")
def fib(n, memo={}):
    """doc"""
    if n < 2: return n
    if n not in memo:
        memo[n] = fib(n - 1) + fib(n - 2)
    return memo[n]
print(fib(90), (lambda *a, **k: (a, k))(1, 2, z=3))
def f(a, b=2, *args, c=3, **kw):
    return a, b, args, c, kw
print(f(1), f(1, 5, 6, 7, c=8, d=9), f(*[1, 2, 3], **{"q": 1}))
def counter():
    n = 0
    def inc():
        nonlocal n
        n += 1
        return n
    return inc
c = counter(); c(); print(c(), c())
def gen(n):
    for i in range(n):
        yield i * 2
    yield from [7, 8]
print(list(gen(3)), next(gen(2)), [*gen(1), 5])
class Animal:
    count = 0
    def __init__(self, name): self.name = name; Animal.count += 1
    def speak(self): return self.name + "?"
    def __repr__(self): return "Animal(%s)" % self.name
    def __eq__(self, other): return self.name == other.name
class Dog(Animal):
    def speak(self): return Animal.speak(self) + " Woof"
dogs = [Dog("Rex"), Dog("Bo")]
print(dogs, [x.speak() for x in dogs], Animal.count, dogs[0] == Dog("Rex"), isinstance(dogs[0], Animal), type(dogs[0]).__name__)
try:
    1 / 0
except (ValueError, ZeroDivisionError) as err:
    print("caught", err, repr(err), type(err))
else:
    print("no")
finally:
    print("finally")
class MyError(Exception): pass
try:
    try:
        raise MyError("bad", 1)
    finally:
        print("cleanup")
except Exception as e:
    print(repr(e), e.args)
def early():
    try:
        return 1
    finally:
        print("fin")
print(early())
for bad in ["int('x')", "[][1]", "{}['k']", "None.foo", "'a' + 1", "1 + 'a'", "undefined", "open('/nonexistent')", "len(5)", "f()", "int([])", "'a'.nope", "[1,2,3]['a']", "1 < 'a'", "import_ x"]:
    try:
        eval(bad)
    except Exception as e:
        print(type(e).__name__, "-", e if bad != "import_ x" else "")
try:
    a, b = [1, 2, 3]
except ValueError as e: print(e)
try:
    import nosuchmodule
except ImportError as e: print(e)
exec("z = 5\nfor q in range(2): print(q, z)")
print(z, eval("z * 2 + 1"))
print(1 < 2 < 3, 1 == 1.0, not 0, 0 or "x", 1 and 0, "yes" if x else "no", x is None, x is not None, ~5, 5 & 3 | 8 ^ 1, 1 << 70 >> 68, True + 1)
print(int("ff", 16), int("0b101", 0), int(" 42 "), int(-3.9), float("1.5"), str(5) + "a", bool([]), hex(255), oct(8), bin(5), ord("a"), chr(8364), round(2.5), round(3.14159, 2), abs(-5), divmod(17, 5), pow(3, 200, 13))
print(list(zip([1, 2], "ab")), list(enumerate("ab", 1)), list(map(str, [1, 2])), list(filter(None, [0, 1, 2])), list(reversed([1, 2])), any([0, 1]), all([]), tuple("ab"), set([1, 1]))
print("a\tb".expandtabs() if False else "ok", "Ab1".isalnum(), "12".isdigit(), "".join(["a", "b"]), "a-b-c".replace("-", "+", 1), "x=1".partition("="), "a\nb\n".splitlines(), "abc".startswith(("x", "a")))
print({1, 2} | {3}, {1, 2} & {2}, {1, 2} - {2}, frozenset([1]) == {1}, [1, 2] == [1, 2], (1, 2) < (1, 3), "a" < "b", [] is None)
if (n := len("abcd")) > 3: print(n)
print("a" "b" 'c', r"\n", """multi
line""", u"u", rb"\x", 0xff, 0o17, 1_000, .5)
assert True, "x"
with open("/tmp/honeypot_test_x", "w") as fh:
    print(fh.write("one\ntwo\n"))
with open("/tmp/honeypot_test_x") as fh:
    print(fh.readline(), [l.strip() for l in fh])
print(open("/tmp/honeypot_test_x").read(), os.path.exists("/tmp/honeypot_test_x"), os.path.getsize("/tmp/honeypot_test_x"))
os.remove("/tmp/honeypot_test_x")
print(sys.argv[1:], __name__, os.path.join("a", "b"), os.path.basename("/x/y.z"), os.path.splitext("y.tar.gz"), os.path.dirname("/x/y"))
