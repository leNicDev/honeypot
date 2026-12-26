import base64, hashlib, json, math, re, string, binascii, zlib, codecs
import urllib.parse, socket, sys, time, os, subprocess, platform
from os.path import join as j
from urllib.parse import quote
exec(base64.b64decode("cHJpbnQoJ2hpIGZyb20gYmFzZTY0Jyk="))
exec(zlib.decompress(zlib.compress(b"print('zipped')")))
print(base64.b64encode(b"hello"), base64.b64decode(b"aGVsbG8=").decode(), base64.b16encode(b"az"), base64.b32encode(b"a"))
print(hashlib.md5(b"a").hexdigest(), hashlib.sha256("x".encode()).hexdigest()[:8]); h = hashlib.sha1(); h.update(b"a"); h.update(b"b"); print(h.hexdigest(), h.digest()[:2])
print(json.dumps({"a": [1, 2.5, None, True], "b": "x\"\né"}), json.loads('{"a": [1, {"b": null}], "c": 1.5}'))
print(json.dumps({"a": [1, 2], "b": {}, "c": {"d": 1}}, indent=2))
print(math.sqrt(16), math.pi, math.floor(2.7), math.ceil(2.1), math.factorial(20), math.gcd(12, 18), round(math.log(10), 6))
print(re.findall(r"\d+", "a1b22"), re.sub(r"(\w)-(\w)", r"\2-\1", "a-b c-d"), re.search(r"(\w+)@(\w+)", "x me@host y").groups(), re.match("b", "ab"), re.split(r"[,;]", "a,b;c"), re.findall("(a)(b)", "abab"))
m = re.compile("(?P<n>[0-9]+)").search("x42"); print(m.group("n"), m.group(0), m.start(), m.span())
print(string.ascii_lowercase, string.digits, binascii.hexlify(b"ab"), binascii.unhexlify("6162"), bytes.fromhex("6869"), b"hi".hex(), codecs.decode("uryyb", "rot13"))
print(quote("a b/c&d"), urllib.parse.unquote("a%20b"), j("a", "b"), bytes([65, 66]), bytes(3), b"ab"[0], b"ab" + b"c", list(b"ab"), "é".encode(), b"\xc3\xa9".decode("utf-8"))
print((5).to_bytes(2, "big"), int.from_bytes(b"\x01\x00", "big"), (255).bit_length(), sys.byteorder, os.sep, os.name if os.name == "posix" else "posix")
print(time.strftime("%Y") > "2020", time.time() > 1e9, isinstance(time.time(), float), sys.maxsize, sys.version_info >= (3, 8), sys.version_info[0], sys.version_info.major)
key = 7
print("".join(chr(ord(c) ^ key) for c in "secret"), bytes(b ^ key for b in b"secret"))
data = [("b", 2), ("a", 1), ("c", 0)]
print(sorted(data), sorted(data, key=lambda t: t[1]), dict(data), max(data, key=lambda t: t[1]))
primes = [n for n in range(2, 50) if all(n % k for k in range(2, int(n ** .5) + 1))]
print(primes, sum(primes))
n, steps = 27, 0
while n != 1:
    n = n // 2 if n % 2 == 0 else 3 * n + 1
    steps += 1
print(steps)
