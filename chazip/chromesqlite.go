package main

// A tiny READ-ONLY SQLite reader, only to count rows (and look at the first bytes of one
// column) in the browser's databases: History, Login Data, Cookies, Web Data. There is
// no SQLite package in deps and we never write, so this is all we need. It follows the
// file format (sqlite.org/fileformat2.html): page 1 holds sqlite_schema, tables are
// b-trees of interior (0x05) and leaf (0x0D) pages, long records spill to overflow pages.
// Anything unexpected is an error, and the caller then reports the count as unknown.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// The error texts of this file are internal diagnostics: a failure here makes the
// caller report the count as unknown (chromemigrate.go), so none of them is ever shown
// to a user and none is translated. They are consts so that the i18n guard can see that.
const (
	msgSQLiteFormat = "μη αναγνωρίσιμη βάση SQLite"
	msgSQLiteWAL    = "η βάση έχει εκκρεμές αρχείο -wal"
	msgSQLiteBudget = "η βάση SQLite χρειάζεται υπερβολικά πολλές αναγνώσεις"
	msgSQLiteEnc    = "%w: κωδικοποίηση %d"
	msgSQLiteTable  = "δεν υπάρχει πίνακας %s"
	msgSQLiteColumn = "δεν υπάρχει στήλη %s"
)

var errSQLiteFormat = errors.New(msgSQLiteFormat)

// errSQLiteWAL: recent rows may still be in the -wal file (the browser did not close
// cleanly), so a count of the main file alone could be wrong.
var errSQLiteWAL = errors.New(msgSQLiteWAL)

type sqliteDB struct {
	r        io.ReaderAt
	pageSize int
	usable   int
	pages    uint32
	budget   int64     // bytes this database may still read: a crafted file cannot make us read forever
	deadline time.Time // and a time limit for the whole database
}

// errSQLiteBudget: the file makes us read far more than its own size (a loop or a
// crafted file), or takes too long. The count is then reported as unknown.
var errSQLiteBudget = errors.New(msgSQLiteBudget)

// sqliteTimeLimit: per database. A real History of a few hundred MB needs well under this.
var sqliteTimeLimit = 20 * time.Second

func openSQLite(path string) (*sqliteDB, func(), error) {
	if st, err := os.Stat(path + "-wal"); err == nil && st.Size() > 0 {
		return nil, nil, errSQLiteWAL
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	db, err := newSQLite(f, st.Size())
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return db, func() { f.Close() }, nil
}

func newSQLite(r io.ReaderAt, size int64) (*sqliteDB, error) {
	h := make([]byte, 100)
	if _, err := r.ReadAt(h, 0); err != nil {
		return nil, errSQLiteFormat
	}
	if string(h[:16]) != "SQLite format 3\x00" {
		return nil, errSQLiteFormat
	}
	ps := int(binary.BigEndian.Uint16(h[16:]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil, errSQLiteFormat
	}
	usable := ps - int(h[20])
	if usable < 480 {
		return nil, errSQLiteFormat
	}
	if enc := binary.BigEndian.Uint32(h[56:]); enc > 1 {
		return nil, fmt.Errorf(msgSQLiteEnc, errSQLiteFormat, enc) // only UTF-8 (Chromium)
	}
	// every page is read about once (b-tree pages once, each overflow page by the one row
	// it belongs to), so a few times the file size is plenty
	return &sqliteDB{r: r, pageSize: ps, usable: usable, pages: uint32(size / int64(ps)),
		budget: 3*size + 16<<20, deadline: time.Now().Add(sqliteTimeLimit)}, nil
}

func (db *sqliteDB) page(n uint32) ([]byte, error) {
	if n < 1 || n > db.pages {
		return nil, errSQLiteFormat
	}
	if db.budget -= int64(db.pageSize); db.budget < 0 || time.Now().After(db.deadline) {
		return nil, errSQLiteBudget
	}
	b := make([]byte, db.pageSize)
	if _, err := db.r.ReadAt(b, int64(n-1)*int64(db.pageSize)); err != nil {
		return nil, err
	}
	return b[:db.usable], nil
}

func sqliteVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// walkTable calls leaf(page, cellOffset) for every row of the table b-tree at root.
func (db *sqliteDB) walkTable(root uint32, leaf func(pg []byte, off int) error) error {
	seen := map[uint32]bool{}
	var walk func(n uint32, depth int) error
	walk = func(n uint32, depth int) error {
		if seen[n] || depth > 40 {
			return errSQLiteFormat // a loop: a damaged file
		}
		seen[n] = true
		pg, err := db.page(n)
		if err != nil {
			return err
		}
		hdr := 0
		if n == 1 {
			hdr = 100
		}
		if hdr+12 > len(pg) {
			return errSQLiteFormat
		}
		typ := pg[hdr]
		cells := int(binary.BigEndian.Uint16(pg[hdr+3:]))
		switch typ {
		case 0x0D:
			ptrs := hdr + 8
			if ptrs+2*cells > len(pg) {
				return errSQLiteFormat
			}
			used := map[int]bool{}
			for i := 0; i < cells; i++ {
				off := int(binary.BigEndian.Uint16(pg[ptrs+2*i:]))
				if off < ptrs+2*cells || off >= len(pg) || used[off] {
					return errSQLiteFormat // two rows in the same place: crafted
				}
				used[off] = true
				if err := leaf(pg, off); err != nil {
					return err
				}
			}
			return nil
		case 0x05:
			ptrs := hdr + 12
			if ptrs+2*cells > len(pg) {
				return errSQLiteFormat
			}
			for i := 0; i < cells; i++ {
				off := int(binary.BigEndian.Uint16(pg[ptrs+2*i:]))
				if off < ptrs || off+4 > len(pg) {
					return errSQLiteFormat
				}
				if err := walk(binary.BigEndian.Uint32(pg[off:]), depth+1); err != nil {
					return err
				}
			}
			return walk(binary.BigEndian.Uint32(pg[hdr+8:]), depth+1)
		}
		return errSQLiteFormat
	}
	return walk(root, 0)
}

// payload returns the whole record of the leaf cell at off (following overflow pages).
func (db *sqliteDB) payload(pg []byte, off int) ([]byte, error) {
	p, n := sqliteVarint(pg[off:])
	if n == 0 {
		return nil, errSQLiteFormat
	}
	off += n
	if _, n = sqliteVarint(pg[off:]); n == 0 { // rowid
		return nil, errSQLiteFormat
	}
	off += n
	if p > 1<<30 || p > uint64(db.pages)*uint64(db.pageSize) {
		return nil, errSQLiteFormat // longer than the file itself
	}
	u := db.usable
	x := u - 35
	local := int(p)
	if int(p) > x {
		m := (u-12)*32/255 - 23
		k := m + (int(p)-m)%(u-4)
		local = m
		if k <= x {
			local = k
		}
	}
	if off+local > len(pg) {
		return nil, errSQLiteFormat
	}
	out := append([]byte{}, pg[off:off+local]...)
	if local == int(p) {
		return out, nil
	}
	if off+local+4 > len(pg) {
		return nil, errSQLiteFormat
	}
	next := binary.BigEndian.Uint32(pg[off+local:])
	maxHops := (int(p)-local)/(u-4) + 1 // the pages this record can need, no more
	seen := map[uint32]bool{}
	for hops := 0; len(out) < int(p); hops++ {
		if next == 0 || hops >= maxHops || seen[next] {
			return nil, errSQLiteFormat // a loop or a chain longer than the record
		}
		seen[next] = true
		op, err := db.page(next)
		if err != nil {
			return nil, err
		}
		next = binary.BigEndian.Uint32(op)
		take := min(int(p)-len(out), len(op)-4)
		out = append(out, op[4:4+take]...)
	}
	return out, nil
}

// record decodes a record into nil, int64, float64 (as raw bits, unused), []byte or string.
func sqliteRecord(b []byte) ([]any, error) {
	hl, n := sqliteVarint(b)
	if n == 0 || int(hl) > len(b) || int(hl) < n {
		return nil, errSQLiteFormat
	}
	var types []uint64
	for i := n; i < int(hl); {
		t, m := sqliteVarint(b[i:int(hl)])
		if m == 0 {
			return nil, errSQLiteFormat
		}
		types = append(types, t)
		i += m
	}
	body := b[hl:]
	var out []any
	for _, t := range types {
		var size int
		switch {
		case t == 0 || t == 8 || t == 9:
			size = 0
		case t >= 1 && t <= 4:
			size = int(t)
		case t == 5:
			size = 6
		case t == 6 || t == 7:
			size = 8
		case t >= 12:
			size = int((t - 12) / 2)
		default:
			return nil, errSQLiteFormat
		}
		if size > len(body) {
			return nil, errSQLiteFormat
		}
		v := body[:size]
		body = body[size:]
		switch {
		case t == 0:
			out = append(out, nil)
		case t == 8:
			out = append(out, int64(0))
		case t == 9:
			out = append(out, int64(1))
		case t <= 6:
			var x int64
			if len(v) > 0 && v[0]&0x80 != 0 {
				x = -1
			}
			for _, c := range v {
				x = x<<8 | int64(c)
			}
			out = append(out, x)
		case t == 7:
			out = append(out, float64(binary.BigEndian.Uint64(v)))
		case t%2 == 0:
			out = append(out, v)
		default:
			out = append(out, string(v))
		}
	}
	return out, nil
}

// table finds a table's root page and its column names in sqlite_schema.
func (db *sqliteDB) table(name string) (uint32, []string, error) {
	var root uint32
	var sql string
	err := db.walkTable(1, func(pg []byte, off int) error {
		b, err := db.payload(pg, off)
		if err != nil {
			return err
		}
		rec, err := sqliteRecord(b)
		if err != nil || len(rec) < 5 {
			return errSQLiteFormat
		}
		typ, _ := rec[0].(string)
		nm, _ := rec[1].(string)
		if typ == "table" && strings.EqualFold(nm, name) {
			r, _ := rec[3].(int64)
			root = uint32(r)
			sql, _ = rec[4].(string)
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	if root == 0 {
		return 0, nil, fmt.Errorf(msgSQLiteTable, name)
	}
	return root, sqliteColumns(sql), nil
}

// sqliteColumns lists the column names of a CREATE TABLE statement, in order.
func sqliteColumns(sql string) []string {
	i, j := strings.Index(sql, "("), strings.LastIndex(sql, ")")
	if i < 0 || j <= i {
		return nil
	}
	var parts []string
	depth, start := 0, i+1
	for k := i + 1; k < j; k++ {
		switch sql[k] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, sql[start:k])
				start = k + 1
			}
		}
	}
	parts = append(parts, sql[start:j])
	var cols []string
	for _, p := range parts {
		f := strings.Fields(p)
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
			continue
		}
		cols = append(cols, strings.Trim(f[0], "\"`[]'"))
	}
	return cols
}

// sqliteCount counts the rows of a table.
func sqliteCount(path, table string) (int, error) {
	db, done, err := openSQLite(path)
	if err != nil {
		return 0, err
	}
	defer done()
	root, _, err := db.table(table)
	if err != nil {
		return 0, err
	}
	n := 0
	err = db.walkTable(root, func([]byte, int) error { n++; return nil })
	return n, err
}

// sqlitePrefixes counts rows of table by the first 3 bytes of a BLOB column, e.g.
// "v10" (user DPAPI key: readable in the locked profile) or "v20" (App-Bound: not).
func sqlitePrefixes(path, table, column string) (map[string]int, error) {
	db, done, err := openSQLite(path)
	if err != nil {
		return nil, err
	}
	defer done()
	root, cols, err := db.table(table)
	if err != nil {
		return nil, err
	}
	ci := -1
	for i, c := range cols {
		if strings.EqualFold(c, column) {
			ci = i
		}
	}
	if ci < 0 {
		return nil, fmt.Errorf(msgSQLiteColumn, column)
	}
	out := map[string]int{}
	err = db.walkTable(root, func(pg []byte, off int) error {
		b, err := db.payload(pg, off)
		if err != nil {
			return err
		}
		rec, err := sqliteRecord(b)
		if err != nil {
			return err
		}
		key := "empty"
		if ci < len(rec) {
			if v, ok := rec[ci].([]byte); ok && len(v) >= 3 {
				key = string(v[:3])
			}
		}
		out[key]++
		return nil
	})
	return out, err
}
