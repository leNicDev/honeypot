package shell

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"strings"
)

// hashPassword implements crypt(3) for md5 ("1", "apr1"), sha256 ("5") and
// sha512 ("6"), as printed by "openssl passwd".
func hashPassword(scheme, password, salt string) string {
	if scheme == "5" || scheme == "6" {
		return shaCrypt(scheme, password, salt[:min(len(salt), 16)])
	}
	return md5Crypt("$"+scheme+"$", password, salt[:min(len(salt), 8)])
}

// writeCrypt64 appends n characters for the three bytes a, b and c.
func writeCrypt64(out *strings.Builder, a, b, c byte, n int) {
	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	v := uint(a)<<16 | uint(b)<<8 | uint(c)
	for range n {
		out.WriteByte(alphabet[v&63])
		v >>= 6
	}
}

func md5Crypt(magic, password, salt string) string {
	alternate := md5.Sum([]byte(password + salt + password))
	h := md5.New()
	h.Write([]byte(password + magic + salt))
	for n := len(password); n > 0; n -= 16 {
		h.Write(alternate[:min(n, 16)])
	}
	for n := len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			h.Write([]byte{0})
		} else {
			h.Write([]byte(password[:1]))
		}
	}
	sum := cryptRounds(md5.New, 1000, h.Sum(nil), []byte(password), []byte(salt))

	var out strings.Builder
	out.WriteString(magic + salt + "$")
	for _, i := range [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}} {
		writeCrypt64(&out, sum[i[0]], sum[i[1]], sum[i[2]], 4)
	}
	writeCrypt64(&out, 0, 0, sum[11], 2)
	return out.String()
}

func cryptRounds(newHash func() hash.Hash, rounds int, sum, password, salt []byte) []byte {
	h := newHash()
	for i := range rounds {
		h.Reset()
		if i&1 != 0 {
			h.Write(password)
		} else {
			h.Write(sum)
		}
		if i%3 != 0 {
			h.Write(salt)
		}
		if i%7 != 0 {
			h.Write(password)
		}
		if i&1 != 0 {
			h.Write(sum)
		} else {
			h.Write(password)
		}
		sum = h.Sum(nil)
	}
	return sum
}

func shaCrypt(scheme, password, salt string) string {
	newHash := sha512.New
	if scheme == "5" {
		newHash = sha256.New
	}
	sum := func(parts ...string) []byte {
		h := newHash()
		for _, part := range parts {
			h.Write([]byte(part))
		}
		return h.Sum(nil)
	}
	// stretch repeats b to n bytes.
	stretch := func(b []byte, n int) string { return strings.Repeat(string(b), n/len(b)+1)[:n] }

	alternate := sum(password, salt, password)
	parts := []string{password, salt, stretch(alternate, len(password))}
	for n := len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			parts = append(parts, string(alternate))
		} else {
			parts = append(parts, password)
		}
	}
	first := sum(parts...)
	p := stretch(sum(strings.Repeat(password, len(password))), len(password))
	s := stretch(sum(strings.Repeat(salt, 16+int(first[0]))), len(salt))
	d := cryptRounds(newHash, 5000, first, []byte(p), []byte(s))

	var out strings.Builder
	out.WriteString("$" + scheme + "$" + salt + "$")
	if scheme == "5" {
		for i, a := 0, [3]int{0, 10, 20}; i < 10; i++ {
			writeCrypt64(&out, d[a[0]], d[a[1]], d[a[2]], 4)
			a = [3]int{(a[2] + 1) % 30, (a[0] + 1) % 30, (a[1] + 1) % 30}
		}
		writeCrypt64(&out, 0, d[31], d[30], 3)
		return out.String()
	}
	for i, a := 0, [3]int{0, 21, 42}; i < 21; i++ {
		writeCrypt64(&out, d[a[0]], d[a[1]], d[a[2]], 4)
		a = [3]int{(a[1] + 1) % 63, (a[2] + 1) % 63, (a[0] + 1) % 63}
	}
	writeCrypt64(&out, 0, 0, d[63], 2)
	return out.String()
}
