package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// Real SQLite files made by Python's sqlite3 (3.53), 512-byte pages so that the tables
// need interior pages and one login spills to overflow pages:
//
//	Login Data: logins 11 rows (8 "v10", 3 "v20"), History: urls 437 rows,
//	Cookies: cookies 40 rows (30 "v20", 10 "v10").
const fixLoginData = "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"
const fixHistory = "H4sIAHjCAGsC/+2ceZiWV3mHzzNsw77v27AzMAznPc+7sg8wrMMAw0ACJMDADDAwwMAM++Y5b0w0blGTGDVuMWrUmGiMtnVputjWqCW12tYudkkXu9i0rm3Vas+EXkmT8/CzluvqP/pd8FzMnHO/38zc3/cAv3Pes21rQ3t3W9XBE6eOtXRXsapQRGpFVZVS/o9KxerFB/nfvV/28U97VKja+54e/PwfHlXqxz3l//7YUtF37Pz5tLO7ZX9HW9fJDv+F7+1qO3m67fiBl3/Ya1VTfV1zfVVz3cqG+qqXDc493nKsrcZ/VG2vUr+xo0dT2fL8NU+f6ujq+V3xErrnM3PbW6vWNzbXr61vqtrStH5TXdPOqo31O6vqtjdvXt/op2+qb2yu8TOrGjY3rt1R17RqXV1TTXd7d0fbSz5zpr2rvXvvgROnj3e/cL3V9Wvqtjc0V+mqxs3NVY3bGxpqus93trX+9GkdLV3de69fsrv9WNsLU1+YcLi9tbXtOLhEdR//c9XquZ4fb0w/pO/Tt+ib9A16lr5OX6Ov0DV6mj5HT9Gn6El6jB6hh+hBup/uobvpDrpC5+gUddBB2ke7qJkaaR2tpCWUkqZ5NJOm0DgaQYOor3+h/EB9Vz3X0baws+VQ27WHrz3+zB3XPn3tqWdcVV5ZW1mpFldXVlLl4e7uzq5FCxcezmrbzrUc65TmZ/1q+wXz0xvPT/vW9n1xvv8uuYx8NeVcX6Nyas+3X47xdWHZ8zKtLXte4QvcRV9r3Clf57t2X+e5fb5Wu1t8nesafZ3j6n2d7Zb4OsuxrzPdPF9nuGm+TnfjfJ3mhvpa5fr6OtVe9nWK7fkaJtujvk6y+32daHf6OsFu8XW8XevrOLvM17E28XWMrfF1tJ3h6yg7wdeRdrivI2ylr8Ov+jLsjC9Dj/kypNWXwbt9GdTky8D1vgxY4Uv/zJfKWl/6zfKl7yRf+ozseTsP6Pmmib6n/K9fPH5eHv2p1+iKnrZGn+jxP0BNV/Rl/94+5d+/I9Sz6gnlVJP/5POP2gHB+6248fut6F/bP5if33j+/+/7/7/nJzeen/Sp7RPMj288P+5d2zuYzzeez71qewXzzY3nm4oFFdfn939xfnTj+dECuj698sXp+sbTdY///mqZ8p3+QTpCOfVVX1UPqU617H/zQtIjK9XS+S/5XiIgO8pH6BEhAXRH2XA9PCSA8CgdpoeFBFAeJUP10JAA0qN4iB4SEkB7xIP14JAA4iMzSA8KCaQ+GqgHhgSwH+kBN+l/UvB8Btg02UQ9MSSATZNO0BNCAtg0yXg9PiSATROP0+NCAtg0PFaPDQn0NjZj9JiQADZNNFqPDglg0+hRelToHzTrqBh5k/5nBc/HwCanM/XMkAA2OZmhZ4QEsMnxdD09JFBL5ml6WkgAm2z8P6FDAtjkaKqeGhLAJuspekroH9g0xWQ9OSRAPzb5pJv0Xxs8XwxsxskCvSAk0F+vcY2uCQlgM+b5en5IAJuxmafnhQSwGUfVujokgM1Yz9VzQ//AJhdz9JyQADY5n61nhwTox5zNukn/WfB8CbCZxKlOQwLYTDjRSUgAm4mJdRwSwGYSseaQADYTbbQJ/QObcRHpKCSAzTjXWocEsBlnC/XCkAD92I/dpP8VwfOlwGbKy/XykAA2U7NMLwsJYDONluqlIQFspnqJXhL6BzaTYrFeHBLAZpIv0otCAthMskIXIQFsJmmu85BA/9lJspv0vz54vgzYzMw6vS4kgM0sWqvXhgSwmek1ek3oH9hMi3pdHxLAZpqv1qtDAthMs1V6VUig/7imK/XKkAA206RO14UE6MdpvOIm/TcFz5cDm3m0VW8NCWAz11v0ltA/sJkVm/XmkAA2s7xRN4YECiGyTXpTSACbWdqgG0IC2MySjXpjSACbWbxBbwgJ0I8zXn+T/ncHz1cAm4XepXeF/oHNvNipd4YECpTyW/WtIQFs5tkt+paQADbzdIfeERLAZp5s19tDAtjM42bdHBLAZs7b9LaQAP04N0036b819I/CweKAPhASwGaR79f7QwLYLLIW3RISwGaR7tP7QgLYLJK9em9IAJtFvEfvCQlgs+Db9e0hAWwW5jZ9W0iAflxEu6/7r1H0JXqAWkmrH6nPq3vVPlUT2jbHKtXyBS9Ll1Dcp/MO0yEwKPDT2VFzVGBQ5KfTI+aIwKDQTyftpl1gUOyn48PmsMCg4E/zIXNIYFD0p81Bc1BgUPinozbTJjAw/tOtP5P/M+H1YXgbZafNaYFBLqO023QLDHIZJV2mS2CQyyg+ZU4JDHIZ8UlzUmCQy8h0mk6BgUFudMKcEBjkMtLHzXHBP4r/dHHsZ/J/Nbw+Cm/94BVzRWCQS5NcNpcFBrk08SVzSWCQS8MXzUWBgZG8uWAuCAxyaaLz5rzAIJdGnzPnBP/IZVScNWcFBvXnKD9z3f9ERV+k+2gvVavvqM+qu9RW/ym2ldevV/E/1ziQO07UXWz7CRSyx7G6k21fgYILKqxeybaPQCGDbNQdbHsLFHLIkSrZ9hIoZJG1cmwrQgqFuH5QWbYkUMikydUrjFXC6wz1Z5Ndve5/gqIv0L20h+aqb6vPqDvVFjWB7fDwi4jhqlis7mE7TKCQyJjVG9gOFSgkMjbq9WyHCBQSGUfqdWwHCxQSGWv1WraDBP1IJBfqNWwHChQSybm6m+0AgUIiOVOvZttfoFB75lS9CvmfEF4PZbV+UL2V7XiBQiYTox5gO06gkMkkUm9hO1agkMlEq/vZjhH8I5Nxoe5jO1qgkMk4V/eyHSVQyGScqTezHSlQyGScqjexHSFQqF3HiXoj8j8jvB7Kav2geojtdIFCJtNIvYftNIFCJlOt3s22SvCPTCaFehfbqQKFTCa5eifbKQKFTCaZegfbyQKFTCapepDtJIGCOxgS9Xa2EwUK9eskVm9D/mvC66Gs1g+qD7OdL1DIZKbVh9jOE/wjk2mhPsi2WqCQyTRXj7CdK1DIZJqpD7CdI1BwH0qq3s92tkAhk2mi3sd2lkAhk2msHmY7U6BQv05ZvRf5T8LroazWD6on2caCf2QyK9TH2bJAIZNZrp5gawQK7ibK1MfYRgKFTGap+ihbLVDIZJaox9kuFChkMovVY2xrBQqZzFh9hO0CgUL9OjPqUeR/meAfmcwL9Vm2SwUK7gnL1WfYLhEoZDLP1KfZLhYoZDJP1afYLhIoZDJP1K+wLQQKmcxj9ctsc4FCJnNWv8Q2EyhkMjfqk2xTgUL9Oo/UJ5D/teH1UFbrB9Vvs10jUMhkkanfYlsvUMhkkarPsV0tUMhkkajfZLtKoJDJIla/wXalQCGTBatfZ1snUMhkYdSvsV0hUMhkEamn2C4XKNSvC61+FfnfElzPoOjWD6pn2G4WKLTDT6fqGttGgUK7/HSifpftJoFCO/10rL7EtkGg0G4/zeqLbDcKFNrxp436AtsNAoV2/elIPc12vUDBnX9afZ7tOsE/3P1XqN9B/neGXwWKbv2g+hrbWwUKmYwS9UdsbxEoZDKK1R+y3SFQyGTE6g/YbhcoZDIy6qtsmwUK7t+M1FfYbhMoZDLS6vfZNgn+0c4/Xagvs90qUGj3n87V7yH/+8PrwZ23JlF/xbZFoJBJE6u/ZLtPoJBJw+ov2O4VKLgL16g/Z7tHoJBJE6mvs71doJBJo9Wfsb1N8I9MRoX6U7a7BQqZjHL1J2x3CRTq11Gm/hj5PxpeDwW5flD9I9sjAgX3UrP6B7btAoVM+iD379keFihk0ge532B7SKCQSR/k/h3bg4J/ZNIHuX/Ltk2gkEkf5P4N21aBQiZNpv6a7QGBQv3apOpZ5L87vB5Kcv2g+g7bLoFCJn2S+222pwQKmfRJ7rfYnhQoZNInuf/KtlPwj0z6JPdf2J4QKGTSJ7nPsT0uUMikT3L/me0xgUImfZL7TbYdAoX6tV+u+Sfk/3J4PZTk+kH1I7aXBAqZ9EnuD9leFChk0ie5P2B7QfCPTPok9z/YnhcoZNInuf/O9pxAIZM+yf03tmcFCpn0Se732Z4RKGTSJ7nfY3taoOB9L7H6LvDvwiU5g5JcP0h92PURKGQy1dSbXW/BPzKZFNSLXS+BQiaTnCrYVQgUMplkROxIoJDJJCXFTgkUvHspUT9he1WgkEmf5P6Y7RWBQv3ar9f8J/IfrskZlOT6QRrCbojgH5lMCxrMbrBAIZNpToPYDRIoZDLNaCC7gQIF70FLaQC7AQKFTKYJ9WfXX6CQyTSmSnaVAoVMpkz92PUTKNSvU0N9kf9xgn9kMitoLLuxAoVMZjmNYTdGoOCdhBmNZjdaoJDJLKVR7EYJFDKZJTSS3UiBQiazmEawGyFQyGTGNJzdcIFCJjNDw9gNEyjUr7OIhiL/4ZqcyeHdZDlVsasSKGQyz2gqu6kChUzmKU1hN0WgkMk8ocnsJgsUMpnHNIndJIFCJnOmiewmChQymRvyP/kJAoVM5hGNZzdeoFC/zjWNQ/7DNTmDklw/SNXsqgUKmSxSmsturkAhk0VCc9jNEShksohpNrvZAoVMFkyz2M0SKGSyMDST3UyBQiaLiGawmyFQyGShaTq76YJ/1K/zgqYh/+GaHKMk1w+SYWcECt3hqxOK2EUChe7y1TFpdlqg0J2+mmkhu4UChe721YZq2dUKFLrjV0e0gN0CgYJ3/WqqYVcj+Id3/hY0n918gUL9ushpHvIfrskxSnL9IC1mt1igkMkopkXsFgkUMhkxFewKgUImI0M5u1yg4L3bEWXsMoFCJiNNKbtU8I/u+tUFJewSgUJ3/uqcYnaxQKG7f3VGjPyHa3KMklw/SKvZrRYoZNIwrWK3SqDgHfiGVrJbKVDIpImojl2dQCGTRtMKdisE/8hkVNBydssFCpmMclrGbplAIZNRRkvZLRUo1K+jlJYg/+GaHONzFJg2sdskUMgkG2pg1yBQyCRHtJHdRoFCJlnTBnYbBP/IpCloPbv1AoVMmpzWsVsnUMikyWgtu7UChUyalNawWyNQqF+bhOqR/3BNjlGS6wdpB7sdAoVMxhFtZ7ddoJDJWFMzu2bBPzLJBW1jt02gkEnOqYldk0Ahk5zRVnZbBQqZ5JS2sNsiUMgkJ7SZ3WaBQv2aY2pE/sM1OUZJrh+kvez2ChQymWjaw26P4B+ZjAu6nd3tAoVMxjndxu42gUIm44x2s9stUMhknNIudrsECpmME9rJbqdAwTNvYrqV3a0Chfp1zHQL8h+uyTFKcv0gHWZ3WPCPTPok9xC7QwKFTPok9yC7gwKFTPokt41dm0Ahkz7JbWXXKlDw5KKEDrA7IFDIZBLTfnb7BQqZTJha2LUIFOrXiaF9yP8pwT8y6ZPck+xOChQy6ZPcTnadAoVM+iT3BLsTAgXPn0rpOLvjAoVM+iT3GLtjAoVM+iS3g12HQCGTPsk9yu6oQCGTPsk9wu6IQKF+7ddr2pH/cE2OUZLrB+kCuwsCBc8gyug8u/MChUz6JPccu3MChUz6JPcsu7MChUz6JPcMuzMChUz6JPc0u9MChUz6JLebXbdAIZM+ye1i1yVQqF/79ZpTwH8ZrskxSnL9IJVc9hIoZNInuY7LCoFCJn2Sa7kkgUImfZL7Ci6VQCGTPsm9yu6qQCGTPsm9wu6KQCGTPsm9zO6yQCGTPsm9xO6S4B/1a79ecxH5D9fkGCW5fpBey+UggUImfZL7Gi4HChQy6ZPcu7kcIFDIpE9yX81lf4FCJn2S+youKwUKmfRJ7l1c9hMoZNInuXdy2Vfwj0z6JPeVXPYRKHheXE53IP/hmlyMklw/SPdxOVqg0Al/Psm9l8tRAoVO+fNJ7pu5HClQ6KQ/n+S+icsRAoVO+/NJ7hu5HC5Q8MQ/TfdwOUzwD0/9K+gNXA4VKGTSJ7mv53KIQKF+7ddrXof8h2tyMUpy/SC9k8spAoVM+iT3HVxOFihk0ie5D3I5SaDguY0RvZ3LiQKFTPok921cThD8oxP/fJL7Vi7HCxQ69c8nuQ9wOU6g0Ml/Psl9C5djBQqd/ufXa+5H/sM1uRgluX6QPsDlHIGCp28aej+XswUKmfRJ7vu4nCVQyKRPch/mcqbgH5n0Se57uZwhUMikT3If4nK6QCGTPsl9D5fTBAqZ9Enuu7msEijUr/16zbuQ/3BNLkZJrh+kj3KpBQqZ9Enu41wuFChk0ie5j3FZK/hHJn2S+xEuFwgUMumT3Ee5rBEoZNInuR/mcr5AIZM+yf0Ql/MECpn0Se4HuawWKNSv/XrNIz3+e3vtL/j/xUN8cJkIr1Bk0ie5T3IZCxQy6ZPcj3PJAoVM+iT3CS6NQMGTkpk+9l9RZZ5NAGgAAA=="
const fixCookies = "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"

func unfix(t *testing.T, s string) []byte {
	t.Helper()
	b, _ := base64.StdEncoding.DecodeString(s)
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

const fakeBookmarks = `{"checksum":"x","roots":{"bookmark_bar":{"type":"folder","children":[
 {"type":"url","url":"https://a"},{"type":"folder","children":[{"type":"url","url":"https://b"},{"type":"url","url":"https://c"}]}]},
 "other":{"type":"folder","children":[{"type":"url","url":"https://d"}]},"synced":{"type":"folder","children":[]}},
 "sync_metadata":"abc","version":1}`

// fakeUserData builds a normal "User Data" with two profiles.
func fakeUserData(t *testing.T) string {
	ud := filepath.Join(t.TempDir(), "User Data")
	ls := `{"os_crypt":{"encrypted_key":"RFBBUEk=","app_bound_encrypted_key":"QVBQQg=="},
	 "profile":{"info_cache":{"Default":{"name":"Εγώ"},"Profile 1":{"name":"Δουλειά"},"Profile 9":{"name":"gone"}},
	 "last_used":"Profile 1","profiles_order":["Default","Profile 1","Profile 9"],"last_active_profiles":["Profile 1"]}}`
	writeFile(t, filepath.Join(ud, "Local State"), []byte(ls))
	writeFile(t, filepath.Join(ud, "lockfile"), nil)
	for _, p := range []string{"Default", "Profile 1"} {
		d := filepath.Join(ud, p)
		writeFile(t, filepath.Join(d, "Bookmarks"), []byte(fakeBookmarks))
		writeFile(t, filepath.Join(d, "Bookmarks.bak"), []byte(fakeBookmarks))
		writeFile(t, filepath.Join(d, "History"), unfix(t, fixHistory))
		writeFile(t, filepath.Join(d, "Login Data"), unfix(t, fixLoginData))
		writeFile(t, filepath.Join(d, "Network", "Cookies"), unfix(t, fixCookies))
		writeFile(t, filepath.Join(d, "Preferences"), []byte(`{"x":1}`))
		writeFile(t, filepath.Join(d, "Extensions", "abc", "1.0", "manifest.json"), []byte(`{}`))
		writeFile(t, filepath.Join(d, "Local Extension Settings", "abc", "000003.log"), []byte("ext data"))
		writeFile(t, filepath.Join(d, "Cache", "Cache_Data", "data_0"), make([]byte, 4096))
		writeFile(t, filepath.Join(d, "Code Cache", "js", "x"), []byte("x"))
		writeFile(t, filepath.Join(d, "Sessions", "Session_1"), []byte("tabs"))
		writeFile(t, filepath.Join(d, "History-journal"), []byte("j"))
	}
	writeFile(t, filepath.Join(ud, "Crashpad", "settings.dat"), []byte("x"))
	return ud
}

func TestChromeSQLiteCounts(t *testing.T) {
	dir := t.TempDir()
	for name, fx := range map[string]string{"Login Data": fixLoginData, "History": fixHistory, "Cookies": fixCookies} {
		writeFile(t, filepath.Join(dir, name), unfix(t, fx))
	}
	if n, err := sqliteCount(filepath.Join(dir, "History"), "urls"); err != nil || n != 437 {
		t.Fatalf("history %d %v", n, err)
	}
	m, err := sqlitePrefixes(filepath.Join(dir, "Login Data"), "logins", "password_value")
	if err != nil || m["v10"] != 8 || m["v20"] != 3 {
		t.Fatalf("logins %v %v", m, err)
	}
	m, err = sqlitePrefixes(filepath.Join(dir, "Cookies"), "cookies", "encrypted_value")
	if err != nil || m["v20"] != 30 || m["v10"] != 10 {
		t.Fatalf("cookies %v %v", m, err)
	}
	if _, err := sqliteCount(filepath.Join(dir, "History"), "nope"); err == nil {
		t.Fatal("missing table counted")
	}
	// a pending WAL means the main file may be stale: unknown, not a wrong number
	writeFile(t, filepath.Join(dir, "History-wal"), []byte("x"))
	if _, err := sqliteCount(filepath.Join(dir, "History"), "urls"); err != errSQLiteWAL {
		t.Fatalf("wal: %v", err)
	}
	// garbage and truncated files are errors, never a panic
	writeFile(t, filepath.Join(dir, "bad"), []byte("SQLite format 3\x00 but nothing else"))
	if _, err := sqliteCount(filepath.Join(dir, "bad"), "urls"); err == nil {
		t.Fatal("garbage accepted")
	}
	b := unfix(t, fixHistory)
	writeFile(t, filepath.Join(dir, "trunc"), b[:len(b)/2])
	if _, err := sqliteCount(filepath.Join(dir, "trunc"), "urls"); err == nil {
		t.Fatal("truncated file counted")
	}
	if got := sqliteColumns(`CREATE TABLE t ("a b" INT, c BLOB DEFAULT (x'00'), d, UNIQUE (a, c), PRIMARY KEY(d))`); strings.Join(got, "|") != "a|c|d" {
		t.Fatalf("columns %q", got)
	}
}

func TestChromeProfilesAndCopy(t *testing.T) {
	ud := fakeUserData(t)
	ps := listChromeProfiles(ud)
	if len(ps) != 2 || ps[0].Dir != "Default" || ps[0].Name != "Εγώ" || ps[1].Dir != "Profile 1" {
		t.Fatalf("profiles %+v", ps)
	}
	c := countProfile(filepath.Join(ud, "Default"))
	if c.Bookmarks != 4 || c.History != 437 || c.Passwords != 11 || c.PasswordsV20 != 3 || c.Cookies != 40 || c.CookiesV20 != 30 {
		t.Fatalf("counts %+v", c)
	}
	if c.Digests["History"] == "" || c.Digests["Network/Cookies"] == "" {
		t.Fatalf("digests %v", c.Digests)
	}
	dst := filepath.Join(t.TempDir(), "live")
	files, _, err := copyUserData(ud, dst, []string{"Profile 1"})
	if err != nil {
		t.Fatal(err)
	}
	if files < 8 {
		t.Fatalf("copied %d files", files)
	}
	for _, want := range []string{"Local State", "Profile 1/History", "Profile 1/Login Data", "Profile 1/Network/Cookies",
		"Profile 1/Extensions/abc/1.0/manifest.json", "Profile 1/Local Extension Settings/abc/000003.log", "Profile 1/Sessions/Session_1"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(want))); err != nil {
			t.Errorf("missing %s", want)
		}
	}
	for _, not := range []string{"Default", "lockfile", "Crashpad", "Profile 1/Cache", "Profile 1/Code Cache", "Profile 1/History-journal"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(not))); err == nil {
			t.Errorf("copied %s", not)
		}
	}
	if bad := verifyCounts(countProfile(filepath.Join(ud, "Profile 1")), countProfile(filepath.Join(dst, "Profile 1"))); len(bad) != 0 {
		t.Fatalf("verify: %v", bad)
	}
	// Local State keeps the os_crypt keys and only the chosen profile
	var ls map[string]any
	b, _ := os.ReadFile(filepath.Join(dst, "Local State"))
	json.Unmarshal(b, &ls)
	oc := ls["os_crypt"].(map[string]any)
	if oc["encrypted_key"] != "RFBBUEk=" || oc["app_bound_encrypted_key"] != "QVBQQg==" {
		t.Fatalf("os_crypt %v", oc)
	}
	prof := ls["profile"].(map[string]any)
	if ic := prof["info_cache"].(map[string]any); len(ic) != 1 || ic["Profile 1"] == nil {
		t.Fatalf("info_cache %v", ic)
	}
	if prof["last_used"] != "Profile 1" || len(prof["profiles_order"].([]any)) != 1 {
		t.Fatalf("profile %v", prof)
	}
	// a damaged copy is caught
	os.WriteFile(filepath.Join(dst, "Profile 1", "Bookmarks"), []byte(`{"roots":{}}`), 0o644)
	if bad := verifyCounts(countProfile(filepath.Join(ud, "Profile 1")), countProfile(filepath.Join(dst, "Profile 1"))); len(bad) < 2 {
		t.Fatalf("damage not caught: %v", bad)
	}
	if _, _, err := copyUserData(ud, dst, []string{"Profile 1"}); err == nil {
		t.Fatal("copied over an existing folder")
	}
	if _, _, err := copyUserData(ud, filepath.Join(t.TempDir(), "x"), []string{"../evil"}); err == nil {
		t.Fatal("path as profile accepted")
	}
}

func TestChromeMigrationRoundTrip(t *testing.T) {
	// copy → encrypt in the vault → decrypt elsewhere → same counts (what the wizard verifies)
	ud := fakeUserData(t)
	v := chromeVault{dir: filepath.Join(t.TempDir(), "chrome")}
	const pw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ωχ-chrome"
	id, err := v.setup(pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyUserData(ud, v.live(), []string{"Default"}); err != nil {
		t.Fatal(err)
	}
	if err := v.lock(t.Context(), id, nil); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "verify")
	if err := v.extractTo(id, out); err != nil {
		t.Fatal(err)
	}
	if bad := verifyCounts(countProfile(filepath.Join(ud, "Default")), countProfile(filepath.Join(out, "live", "Default"))); len(bad) != 0 {
		t.Fatalf("round trip: %v", bad)
	}
	m := chromeMigration{Browser: "chrome", Profiles: []string{"Default"}, When: time.Now(), Counts: map[string]profileCounts{"Default": countProfile(filepath.Join(ud, "Default"))}}
	if err := v.saveMigration(m); err != nil {
		t.Fatal(err)
	}
	got, ok := v.migration()
	if !ok || got.v20Passwords() != 3 || got.Counts["Default"].History != 437 {
		t.Fatalf("marker %+v %v", got, ok)
	}
	b, _ := os.ReadFile(v.migrationFile())
	if strings.Contains(string(b), "example") || strings.Contains(string(b), "Digests") {
		t.Fatal("marker holds more than counts")
	}
	os.WriteFile(v.migrationFile(), []byte(`{"browser":"chrome","profiles":["../x"]}`), 0o600)
	if _, ok := v.migration(); ok {
		t.Fatal("bad marker accepted")
	}
}

func TestChromeWipeTargets(t *testing.T) {
	ud := fakeUserData(t)
	prof := filepath.Join(ud, "Default")
	outside := filepath.Join(t.TempDir(), "outside")
	writeFile(t, filepath.Join(outside, "keep.txt"), []byte("not yours"))
	linked := runtime.GOOS != "windows" && os.Symlink(outside, filepath.Join(prof, "IndexedDB")) == nil
	if runtime.GOOS != "windows" {
		os.Symlink(filepath.Join(outside, "keep.txt"), filepath.Join(prof, "Top Sites"))
	}
	items := chromeWipeTargets(prof)
	rels := map[string]wipeItem{}
	for _, it := range items {
		rels[it.Rel] = it
		for _, f := range it.Files {
			if !insideNoLinks(prof, f) {
				t.Fatalf("outside the profile: %s", f)
			}
		}
	}
	for _, want := range []string{"History", "History-journal", "Bookmarks", "Bookmarks.bak", "Login Data", "Network/Cookies",
		"Preferences", "Cache", "Code Cache", "Sessions", "Extensions", "Local Extension Settings"} {
		if _, ok := rels[want]; !ok {
			t.Errorf("not in wipe list: %s", want)
		}
	}
	if linked {
		if _, ok := rels["IndexedDB"]; ok {
			t.Fatal("followed a linked folder")
		}
		if _, ok := rels["Top Sites"]; ok {
			t.Fatal("followed a linked file")
		}
	}
	if rels["Cache"].Bytes != 4096 || len(rels["Local Extension Settings"].Files) != 1 {
		t.Fatalf("cache %+v", rels["Cache"])
	}
	if _, ok := rels["Local State"]; ok {
		t.Fatal("Local State must stay")
	}
	for _, bad := range []string{filepath.Join(prof, ".."), prof, filepath.Join(ud, "Local State"), filepath.Join(prof, "..", "Default", "..", "Local State")} {
		if insideNoLinks(prof, bad) {
			t.Fatalf("accepted %s", bad)
		}
	}
	for _, rel := range append(append([]string{}, chromeWipeFiles...), chromeWipeDirs...) {
		if strings.Contains(rel, "..") || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
			t.Fatalf("bad wipe entry %q", rel)
		}
	}
	// removing what was shredded leaves an empty, usable profile folder
	for _, it := range items {
		for _, f := range it.Files {
			os.Remove(f)
		}
		if it.Dir {
			removeEmptyTreeForTest(filepath.Join(prof, filepath.FromSlash(it.Rel)))
		}
	}
	if !isDir(prof) {
		t.Fatal("profile folder gone")
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep.txt")); err != nil || string(b) != "not yours" {
		t.Fatal("touched a file outside the profile")
	}
}

func removeEmptyTreeForTest(d string) {
	var ds []string
	filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() {
			ds = append(ds, p)
		}
		return nil
	})
	for i := len(ds) - 1; i >= 0; i-- {
		os.Remove(ds[i])
	}
}

func TestChromeURLArg(t *testing.T) {
	exists := func(p string) bool { return strings.HasSuffix(strings.ToLower(p), "page.html") }
	for in, want := range map[string]string{
		"https://example.com/a?b=c#d":   "https://example.com/a?b=c#d",
		"  HTTP://Example.com  ":        "http://Example.com",
		`C:\Users\me\Docs\page.html`:    "file:///C:/Users/me/Docs/page.html",
		"file:///C:/Users/me/page.html": "file:///C:/Users/me/page.html",
		`C:\Users\me\My Docs\page.html`: "file:///C:/Users/me/My%20Docs/page.html",
	} {
		if got, ok := chromeURLArg(in, exists); !ok || got != want {
			t.Errorf("%q → %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "--load-extension=C:\\evil", "-incognito", "javascript:alert(1)", "chrome://settings",
		"file:///C:/Windows/System32/cmd.exe", `C:\x\missing.html`, `\\server\share\page.html`, "https://", "https://a\nb",
		"https://a\tb", `C:\a\..\page.html`, "ms-settings:defaultapps", "data:text/html,hi", "https://a\x00b"} {
		if got, ok := chromeURLArg(bad, exists); ok {
			t.Errorf("accepted %q → %q", bad, got)
		}
	}
	id, u, ok := parseChromeURLMessage(chromeURLMessage("brave", "https://x/a b"))
	if !ok || id != "brave" || u != "https://x/a b" {
		t.Fatalf("message %q %q", id, u)
	}
	// r45 LOW: no control character reaches the inbox (a \r\n would start a message of its own)
	for _, in := range []string{"https://x/a\r\n::chrome-url:edge\thttps://evil", "https://x/\x00a\x1b[2J\u0085\x7f", "https://x/a\tb"} {
		m := chromeURLMessage("bra\nve", in)
		if strings.IndexFunc(m[len(chromeURLRequest):], func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f || r >= 0x80 && r < 0xa0 }) >= 0 ||
			strings.Count(m, "\t") != 1 || strings.Contains(m, "\n") || strings.Contains(m, "\r") {
			t.Errorf("control characters in %q", m)
		}
		if id, _, ok := parseChromeURLMessage(m); !ok || id != "brave" {
			t.Errorf("%q: %q %v", m, id, ok)
		}
	}
	if _, _, ok := parseChromeURLMessage("::chrome:chrome"); ok {
		t.Fatal("old chrome request read as a link")
	}
	args := chromeArgs(`C:\live`, []string{"--evil"})
	if args[len(args)-2] != "--" || args[0] != `--user-data-dir=C:\live` {
		t.Fatalf("args %q", args)
	}
	if a := chromeArgs("x", nil); a[len(a)-1] == "--" {
		t.Fatal("dangling --")
	}
}

func TestChromeURLHandlerPlan(t *testing.T) {
	plan := urlHandlerPlan("chrome", "Chrome", `C:\Program Files\Zzip\Zzip.exe`, `C:\Program Files\Google\Chrome\Application\chrome.exe`)
	get := func(key, name string) string {
		for _, r := range plan {
			if r.Key == key && r.Name == name {
				return r.Value
			}
		}
		t.Fatalf("missing %s [%s]", key, name)
		return ""
	}
	if got := get(`Software\Classes\ZzipChromeURL\shell\open\command`, ""); got != `"C:\Program Files\Zzip\Zzip.exe" --chrome-url chrome --single-argument "%1"` {
		t.Fatalf("command %s", got)
	}
	cl := `Software\Clients\StartMenuInternet\ZzipChrome`
	for _, n := range []string{"http", "https"} {
		if get(cl+`\Capabilities\URLAssociations`, n) != "ZzipChromeURL" {
			t.Fatal(n)
		}
	}
	if get(cl+`\Capabilities\FileAssociations`, ".html") != "ZzipChromeURL" {
		t.Fatal(".html")
	}
	if get(`Software\RegisteredApplications`, "Zzip Chrome (κλειδωμένο)") != cl+`\Capabilities` {
		t.Fatal("RegisteredApplications")
	}
	if get(cl+`\Capabilities\StartMenu`, "StartMenuInternet") != "ZzipChrome" {
		t.Fatal("StartMenu")
	}
	for _, r := range plan {
		// user level only, and only our own keys (never the browser's or the defaults)
		if !strings.HasPrefix(r.Key, `Software\Classes\ZzipChromeURL`) && !strings.HasPrefix(r.Key, cl) && r.Key != `Software\RegisteredApplications` {
			t.Fatalf("touches %s", r.Key)
		}
		if strings.Contains(r.Key, "UserChoice") || strings.Contains(r.Key, `\http`) {
			t.Fatalf("sets a default: %s", r.Key)
		}
	}
	trees, regApp := urlHandlerUndo("edge", "Edge")
	if len(trees) != 2 || trees[0] != `Software\Classes\ZzipEdgeURL` || trees[1] != `Software\Clients\StartMenuInternet\ZzipEdge` || regApp != "Zzip Edge (κλειδωμένο)" {
		t.Fatalf("undo %v %s", trees, regApp)
	}
}

func TestChromeLockStep(t *testing.T) {
	s := time.Second
	cases := []struct {
		force, alive bool
		el           time.Duration
		closes       int
		term         time.Duration
		want         chromeLockAction
	}{
		{false, false, 0, 0, -1, lockRelock},  // already closed
		{true, false, 0, 0, -1, lockRelock},   // panic, already closed
		{true, true, 0, 0, -1, lockTerminate}, // panic: at once, no questions
		{true, true, 1 * s, 0, 0, lockWait},   // terminated: let it release its files
		{true, true, 4 * s, 0, 0, lockRelock}, // then relock whatever happens
		{false, true, 0, 0, -1, lockSendClose},
		{false, true, 4 * s, 1, -1, lockWait},
		{false, true, 5 * s, 1, -1, lockSendClose}, // asked again (e.g. «Leave site?»)
		{false, true, 7 * s, 2, -1, lockWait},
		{false, true, 8 * s, 2, -1, lockTerminate}, // session over: no plaintext stays
		{false, true, 9 * s, 2, 8 * s, lockWait},
		{false, false, 9 * s, 2, 8 * s, lockRelock},
	}
	for i, c := range cases {
		if got := chromeLockStep(c.force, c.alive, c.el, c.closes, c.term); got != c.want {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}
	// simulated run: a browser that ignores WM_CLOSE ends up terminated, never before
	// the polite requests, and the loop always ends in a relock
	for _, force := range []bool{false, true} {
		el, closes, term, alive := time.Duration(0), 0, time.Duration(-1), true
		var seq []chromeLockAction
		for step := 0; step < 1000; step++ {
			a := chromeLockStep(force, alive, el, closes, term)
			seq = append(seq, a)
			if a == lockRelock {
				break
			}
			switch a {
			case lockSendClose:
				closes++
			case lockTerminate:
				term = el
				alive = false
			}
			el += 200 * time.Millisecond
		}
		if seq[len(seq)-1] != lockRelock {
			t.Fatalf("force=%v never relocks", force)
		}
		if !force && (seq[0] != lockSendClose || closes != 2) {
			t.Fatalf("not polite first: %v", seq[:3])
		}
		if force && closes != 0 {
			t.Fatal("panic waited for windows")
		}
	}
}

func TestChromeTree(t *testing.T) {
	procs := []procEntry{
		{PID: 100, PPID: 4, Exe: "chrome.exe", Created: 1000},   // ours (root)
		{PID: 101, PPID: 100, Exe: "chrome.exe", Created: 1001}, // renderer
		{PID: 102, PPID: 101, Exe: "chrome.exe", Created: 1002}, // grandchild
		{PID: 103, PPID: 100, Exe: "notepad.exe", Created: 1003},
		{PID: 200, PPID: 4, Exe: "chrome.exe", Created: 500},    // the user's normal Chrome
		{PID: 201, PPID: 200, Exe: "chrome.exe", Created: 501},  // its child
		{PID: 300, PPID: 100, Exe: "chrome.exe", Created: 900},  // older than "parent" 100: recycled PID
		{PID: 400, PPID: 999, Exe: "chrome.exe", Created: 1500}, // in our job (parent gone)
	}
	got := chromeTree(procs, 100, 1000, map[uint32]bool{400: true, 77: true}, "chrome.exe")
	if want := []uint32{100, 101, 102, 400}; len(got) != len(want) || got[0] != 100 || got[1] != 101 || got[2] != 102 || got[3] != 400 {
		t.Fatalf("tree %v", got)
	}
	// the root PID was recycled by another program: not ours any more
	if got := chromeTree(procs, 200, 12345, nil, "chrome.exe"); len(got) != 0 {
		t.Fatalf("recycled root %v", got)
	}
}

// lnk builds a shell link like Windows does (LinkInfo with a local base path, unicode strings).
func lnk(target, args string, withLinkInfo bool) []byte {
	var b bytes.Buffer
	flags := uint32(lnkIsUnicode)
	if withLinkInfo {
		flags |= lnkHasLinkInfo
	}
	if args != "" {
		flags |= lnkHasArgs
	}
	if !withLinkInfo {
		flags |= lnkHasRelPath
	}
	hdr := make([]byte, 0x4C)
	binary.LittleEndian.PutUint32(hdr, 0x4C)
	copy(hdr[4:], lnkCLSID)
	binary.LittleEndian.PutUint32(hdr[0x14:], flags)
	b.Write(hdr)
	if withLinkInfo {
		base := append([]byte(target), 0)
		info := make([]byte, 0x1C)
		binary.LittleEndian.PutUint32(info[4:], 0x1C)
		binary.LittleEndian.PutUint32(info[8:], 1)
		binary.LittleEndian.PutUint32(info[0x10:], 0x1C)
		binary.LittleEndian.PutUint32(info[0x18:], uint32(0x1C+len(base)))
		info = append(append(info, base...), 0)
		binary.LittleEndian.PutUint32(info, uint32(len(info)))
		b.Write(info)
	}
	str := func(s string) {
		u := utf16.Encode([]rune(s))
		binary.Write(&b, binary.LittleEndian, uint16(len(u)))
		binary.Write(&b, binary.LittleEndian, u)
	}
	if !withLinkInfo {
		str(target)
	}
	if args != "" {
		str(args)
	}
	b.Write([]byte{0, 0, 0, 0})
	return b.Bytes()
}

func TestChromeShortcuts(t *testing.T) {
	li, err := parseLnk(lnk(`C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Profile 1"`, true))
	if err != nil || li.Target != `C:\Program Files\Google\Chrome\Application\chrome.exe` || li.Args != `--profile-directory="Profile 1"` {
		t.Fatalf("%+v %v", li, err)
	}
	if !isBrowserShortcut(li, "chrome.exe") || isBrowserShortcut(li, "msedge.exe") {
		t.Fatal("match")
	}
	li, err = parseLnk(lnk(`..\..\Application\CHROME.EXE`, "", false))
	if err != nil || !isBrowserShortcut(li, "chrome.exe") {
		t.Fatalf("relative %+v %v", li, err)
	}
	for _, args := range []string{"--profile-directory=Default --app-id=abcdef", "--app=https://x", "--incognito", "--user-data-dir=C:\\x"} {
		li, _ := parseLnk(lnk(`C:\Chrome\chrome.exe`, args, true))
		if isBrowserShortcut(li, "chrome.exe") {
			t.Errorf("replaced a special shortcut: %s", args)
		}
	}
	li, _ = parseLnk(lnk(`C:\Program Files\Zzip\Zzip.exe`, "--chrome chrome", true))
	if isBrowserShortcut(li, "chrome.exe") {
		t.Fatal("our own shortcut matched")
	}
	for _, bad := range [][]byte{nil, []byte("not a link"), lnk("x", "y", true)[:0x50], append(lnk("x", "", true)[:0x4C], 0xff, 0xff)} {
		if _, err := parseLnk(bad); err == nil && len(bad) < 0x4C {
			t.Fatal("garbage parsed")
		}
	}
	p := planShortcut(filepath.Join("Desktop", "Google Chrome.lnk"), false, "Chrome")
	if p.InPlace || p.NewPath != filepath.Join("Desktop", "Chrome (κλειδωμένο).lnk") {
		t.Fatalf("%+v", p)
	}
	p = planShortcut(filepath.Join("TaskBar", "Google Chrome.lnk"), true, "Chrome")
	if !p.InPlace || p.NewPath != p.Path {
		t.Fatalf("taskbar pin must be rewritten in place: %+v", p)
	}
	if winBase(`C:\a\b.exe`) != "b.exe" || winBase("b.exe") != "b.exe" {
		t.Fatal("winBase")
	}
}

// #13: a crafted 4 MiB file whose 25 000 rows all point to one record with a looping
// 61-page overflow chain must not make us read for minutes.
func TestChromeSQLiteAmplification(t *testing.T) {
	const ps, npages, cells = 65536, 64, 25000
	d := make([]byte, ps*npages)
	copy(d, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(d[16:], 1)
	pg := d[100:]
	pg[0] = 0x0D
	binary.BigEndian.PutUint16(pg[3:], cells)
	cell := 100 + 8 + 2*cells
	for i := 0; i < cells; i++ {
		binary.BigEndian.PutUint16(pg[8+2*i:], uint16(cell))
	}
	p := 8199 + 60000 + 65532*60
	d[cell], d[cell+1], d[cell+2], d[cell+3], d[cell+4] = byte(0x80|p>>21), byte(0x80|(p>>14)&0x7F), byte(0x80|(p>>7)&0x7F), byte(p&0x7F), 1
	m := (ps-12)*32/255 - 23
	local := m
	if k := m + (p-m)%(ps-4); k <= ps-35 {
		local = k
	}
	binary.BigEndian.PutUint32(d[cell+5+local:], 2)
	for n := 2; n <= npages; n++ {
		binary.BigEndian.PutUint32(d[(n-1)*ps:], uint32(2+(n-1)%(npages-1)))
	}
	st := time.Now()
	db, err := newSQLite(bytes.NewReader(d), int64(len(d)))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	db.walkTable(1, func(pg []byte, off int) error { db.payload(pg, off); calls++; return nil })
	if el := time.Since(st); el > 3*time.Second {
		t.Fatalf("took %v", el)
	}
	if calls > 1 {
		t.Fatalf("duplicate cell offsets accepted (%d rows)", calls)
	}
	// even with distinct offsets, the per-database read budget ends it
	db, _ = newSQLite(bytes.NewReader(d), int64(len(d)))
	pg1, _ := db.page(1)
	for i := 0; i < 200; i++ {
		db.payload(pg1, cell)
	}
	if _, err := db.page(1); err != errSQLiteBudget {
		t.Fatalf("budget not enforced: %v", err)
	}
	// and a time limit
	old := sqliteTimeLimit
	sqliteTimeLimit = -time.Second
	defer func() { sqliteTimeLimit = old }()
	db, _ = newSQLite(bytes.NewReader(d), int64(len(d)))
	if _, err := db.page(1); err != errSQLiteBudget {
		t.Fatalf("deadline not enforced: %v", err)
	}
}

func FuzzChromeSQLite(f *testing.F) {
	h := make([]byte, 4096)
	copy(h, "SQLite format 3\x00")
	h[16], h[17], h[100] = 0x10, 0x00, 0x0D
	f.Add(h)
	f.Fuzz(func(t *testing.T, d []byte) {
		db, err := newSQLite(bytes.NewReader(d), int64(len(d)))
		if err != nil {
			return
		}
		visit := func(pg []byte, off int) error {
			if b, err := db.payload(pg, off); err == nil {
				sqliteRecord(b)
			}
			return nil
		}
		if root, _, err := db.table("logins"); err == nil {
			db.walkTable(root, visit)
		}
		db.walkTable(1, visit)
	})
}

func FuzzChromeLnk(f *testing.F) {
	f.Add(lnk(`C:\Chrome\chrome.exe`, "--x", true))
	f.Add(lnk(`..\chrome.exe`, "", false))
	f.Fuzz(func(t *testing.T, d []byte) {
		if li, err := parseLnk(d); err == nil {
			isBrowserShortcut(li, "chrome.exe")
		}
	})
}

func TestChromeLegacyWipeLinkSafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	ud := fakeUserData(t)
	outside := filepath.Join(t.TempDir(), "victim")
	writeFile(t, filepath.Join(outside, "Cookies"), []byte("keep"))
	writeFile(t, filepath.Join(outside, "Sessions", "s"), []byte("keep"))
	// Network\ is a junction/link to somewhere else, and a whole "profile" is a link
	os.RemoveAll(filepath.Join(ud, "Default", "Network"))
	os.Symlink(outside, filepath.Join(ud, "Default", "Network"))
	os.Symlink(outside, filepath.Join(ud, "Profile 7"))
	dirs := normalProfileDirs(ud)
	if len(dirs) != 2 {
		t.Fatalf("profiles %v", dirs)
	}
	for _, p := range dirs {
		for _, it := range wipeTargetsIn(p, []string{"Network/Cookies", "History"}, []string{"Network", "Sessions"}) {
			if strings.HasPrefix(it.Rel, "Network") && strings.Contains(p, "Default") {
				t.Fatalf("followed the Network link: %+v", it)
			}
			for _, f := range it.Files {
				if strings.HasPrefix(f, outside) {
					t.Fatalf("outside: %s", f)
				}
			}
		}
	}
}

func TestChromeMigrationMarkerChecks(t *testing.T) {
	v := chromeVault{dir: t.TempDir()}
	for _, bad := range []string{`{"browser":"chrome","profiles":["..\\x"]}`, `{"browser":"chrome","profiles":["a/b"]}`,
		`{"browser":"evil","profiles":["Default"]}`, `{"browser":"chrome","profiles":[]}`, `{`} {
		os.WriteFile(v.migrationFile(), []byte(bad), 0o600)
		if _, ok := v.migration(); ok {
			t.Errorf("accepted %s", bad)
		}
	}
	os.WriteFile(v.migrationFile(), []byte(`{"browser":"edge","profiles":["Default","Profile 2"]}`), 0o600)
	if _, ok := v.migration(); !ok {
		t.Fatal("good marker refused")
	}
}

func TestChromeCSVHelpers(t *testing.T) {
	for n, want := range map[string]bool{"Chrome Passwords.csv": true, "Microsoft Edge Passwords (1).csv": true, "Brave Passwords.CSV": true,
		"Κωδικοί πρόσβασης Chrome.csv": true, "budget.csv": false, "passwords.txt": false} {
		if isPasswordCSV(n) != want {
			t.Errorf("%s", n)
		}
	}
	d := t.TempDir()
	old := filepath.Join(d, "Chrome Passwords.csv")
	writeFile(t, old, []byte("x"))
	past := time.Now().Add(-time.Hour)
	os.Chtimes(old, past, past)
	since := time.Now().Add(-time.Minute)
	writeFile(t, filepath.Join(d, "Chrome Passwords (1).csv"), []byte("x"))
	writeFile(t, filepath.Join(d, "other.csv"), []byte("x"))
	got := newPasswordCSVs([]string{d, filepath.Join(d, "missing")}, since)
	if len(got) != 1 || filepath.Base(got[0]) != "Chrome Passwords (1).csv" {
		t.Fatalf("new csv %v", got)
	}
	roots := []string{filepath.Join(d, "OneDrive"), ""}
	if cloudRootOf(filepath.Join(d, "OneDrive", "Desktop", "x.csv"), roots) == "" || cloudRootOf(filepath.Join(d, "OneDriveX", "x.csv"), roots) != "" ||
		cloudRootOf(filepath.Join(d, "Downloads", "x.csv"), roots) != "" {
		t.Fatal("cloudRootOf")
	}
}

func TestChromeShortcutManifestSeal(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	l := []shortcutBackup{{Orig: `C:\Users\me\Desktop\Google Chrome.lnk`, Backup: `C:\v\shortcuts\1-Google Chrome.lnk`, New: `C:\Users\me\Desktop\Chrome (κλειδωμένο).lnk`}}
	b, err := sealShortcuts(key, l)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openShortcuts(key, b)
	if err != nil || len(got) != 1 || got[0] != l[0] {
		t.Fatalf("%v %v", got, err)
	}
	tampered := bytes.Replace(b, []byte(`Google Chrome.lnk`), []byte(`..\\..\\Startup\\evil.lnk`), 1)
	if _, err := openShortcuts(key, tampered); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	if _, err := openShortcuts(bytes.Repeat([]byte{8}, 32), b); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := openShortcuts(key, []byte(`[{"Orig":"C:\\x.lnk"}]`)); err == nil {
		t.Fatal("unsealed (old) manifest accepted")
	}
	if _, err := sealShortcuts(key[:8], l); err == nil {
		t.Fatal("short key")
	}
	if e, err := sealShortcuts(key, nil); err != nil {
		t.Fatal(err)
	} else if got, err := openShortcuts(key, e); err != nil || len(got) != 0 {
		t.Fatalf("empty %v %v", got, err)
	}
}

func TestChromeShortcutPathAllowed(t *testing.T) {
	base := t.TempDir()
	desk := filepath.Join(base, "Desktop")
	start := filepath.Join(base, "Start Menu", "Programs")
	os.MkdirAll(filepath.Join(start, "Google"), 0o755)
	os.MkdirAll(desk, 0o755)
	os.MkdirAll(filepath.Join(base, "Startup"), 0o755)
	roots := []shortcutRoot{{Dir: desk}, {Dir: start, Deep: true}}
	for p, want := range map[string]bool{
		filepath.Join(desk, "Google Chrome.lnk"):                     true,
		filepath.Join(start, "Google", "Google Chrome.lnk"):          true,
		filepath.Join(start, "Chrome.lnk"):                           true,
		filepath.Join(desk, "x.exe"):                                 false,
		filepath.Join(desk, "sub", "x.lnk"):                          false, // desktop: top level only
		filepath.Join(base, "Startup", "evil.lnk"):                   false,
		filepath.Join(desk, "..", "Startup", "evil.lnk"):             false,
		filepath.Join(start, "..", "..", "Startup", "evil.lnk"):      false,
		filepath.Join(start, "Google", "..", "..", "..", "evil.lnk"): false,
	} {
		if shortcutPathAllowed(p, roots) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
	if runtime.GOOS != "windows" {
		os.Symlink(filepath.Join(base, "Startup"), filepath.Join(start, "Linked"))
		if shortcutPathAllowed(filepath.Join(start, "Linked", "evil.lnk"), roots) {
			t.Fatal("followed a link in the Start menu")
		}
		os.RemoveAll(desk)
		os.Symlink(filepath.Join(base, "Startup"), desk)
		if shortcutPathAllowed(filepath.Join(desk, "evil.lnk"), roots) {
			t.Fatal("Desktop itself replaced by a link")
		}
	}
}

// QA #7: values we do not touch keep their exact text (no float64 on the way).
func TestChromeLocalStateExact(t *testing.T) {
	in := `{"big":9007199254740993,"f":1.10,"html":"<a&b>","os_crypt":{"encrypted_key":"RFBB"},` +
		`"profile":{"info_cache":{"Default":{"n":12345678901234567890},"Profile 1":{}},"last_used":"Default","profiles_order":["Default","Profile 1"],"x":-0.0}}`
	out, err := pruneLocalState([]byte(in), []string{"Default"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`9007199254740993`, `1.10`, `"<a&b>"`, `12345678901234567890`, `-0.0`, `"encrypted_key":"RFBB"`, `"profiles_order":["Default"]`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("lost %s in %s", want, out)
		}
	}
	if strings.Contains(string(out), "Profile 1") {
		t.Fatalf("not pruned: %s", out)
	}
	if _, err := pruneLocalState([]byte(`[1]`), []string{"Default"}); err == nil {
		t.Fatal("non-object accepted")
	}
	// Chromium's own Guest/System profiles are never offered or copied
	ud := fakeUserData(t)
	ls := `{"profile":{"info_cache":{"Default":{"name":"a"},"Guest Profile":{"name":"g"},"System Profile":{"name":"s"}}}}`
	writeFile(t, filepath.Join(ud, "Local State"), []byte(ls))
	os.MkdirAll(filepath.Join(ud, "Guest Profile"), 0o755)
	os.MkdirAll(filepath.Join(ud, "System Profile"), 0o755)
	for _, p := range listChromeProfiles(ud) {
		if notMigratable(p.Dir) {
			t.Fatalf("offered %s", p.Dir)
		}
	}
	if _, _, err := copyUserData(ud, filepath.Join(t.TempDir(), "x"), []string{"Guest Profile"}); err == nil {
		t.Fatal("Guest Profile copied")
	}
}

// Forensics: plaintext steps happen in protected folders; crash leftovers can be shredded
// without the password, and never through a link.
func TestChromeLeftovers(t *testing.T) {
	v := chromeVault{dir: filepath.Join(t.TempDir(), "chrome")}
	const pw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ωχ-chrome"
	id, err := v.setup(pw)
	if err != nil {
		t.Fatal(err)
	}
	var protected []string
	old := chromeProtectDir
	chromeProtectDir = func(d string) { protected = append(protected, d) }
	defer func() { chromeProtectDir = old }()
	if _, err := v.unlock(pw); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(v.live(), "Default", "History"), []byte("bank.gr"))
	if err := v.lock(t.Context(), id, nil); err != nil {
		t.Fatal(err)
	}
	protected = nil
	if _, err := v.unlock(pw); err != nil { // from the archive: through work/unpack
		t.Fatal(err)
	}
	if len(protected) < 2 || protected[0] != v.work() || protected[len(protected)-1] != v.live() {
		t.Fatalf("protected %v", protected)
	}
	if isDir(filepath.Join(v.work(), "unpack")) {
		t.Fatal("unpack folder left")
	}
	// a crash: live/ stays, plus a partial unpack and a 2.2-style .migrate
	writeFile(t, filepath.Join(v.work(), "unpack", "live", "x"), []byte("secret"))
	writeFile(t, filepath.Join(v.dir, ".migrate", "Default", "Login Data"), []byte("secret"))
	if len(v.leftovers()) != 2 {
		t.Fatalf("leftovers %v", v.leftovers())
	}
	v.wipeLeftovers()
	if len(v.leftovers()) != 0 || v.state() != vaultOpen {
		t.Fatal("wipeLeftovers must not touch live/")
	}
	if err := v.discardLive(); err != nil {
		t.Fatal(err)
	}
	if v.state() != vaultLocked {
		t.Fatal("still open")
	}
	if _, err := v.unlock(pw); err != nil { // the archive is as it was at the last lock
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(v.live(), "Default", "History")); string(b) != "bank.gr" {
		t.Fatalf("archive changed: %q", b)
	}
	v.lock(t.Context(), id, nil)
	if runtime.GOOS != "windows" {
		victim := filepath.Join(t.TempDir(), "victim")
		writeFile(t, filepath.Join(victim, "keep"), []byte("keep"))
		os.Symlink(victim, v.live())
		v.discardLive()
		if b, err := os.ReadFile(filepath.Join(victim, "keep")); err != nil || string(b) != "keep" {
			t.Fatal("followed a live/ link")
		}
		if _, err := os.Lstat(v.live()); err == nil {
			t.Fatal("link not removed")
		}
	}
}
