package store

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// smallTables do not grow with people, letters or time, so a statement may
// scan them.
var smallTables = map[string]string{
	"acceptance_keys":     "a key for 90 days",
	"domain_key_waits":    "at most maxKeyWaits",
	"kt_heads":            "read from its index of signed heads, which the log prunes",
	"kt_meta":             "one row",
	"kt_seed":             "one row",
	"kt_nodes_prev":       "the nodes of the builds under way",
	"kt_stuck":            "addresses whose record cannot enter the log: a fault, and counted as one",
	"kt_witness_evidence": "bounded per log",
	"kt_witness_restarts": "bounded per log",
	"kt_witnessed":        "the logs this post office is a witness of",
	"outbox_reports":      "at most MaxQueuedReports",
	"push_tickets":        "a push gateway and an own domain",
	"schema_migrations":   "one per migration",
}

// scansAllowed are the other statements that may read more than the rows
// they are about, by the function that holds them, or by their name for the
// prepared ones.
var scansAllowed = map[string]string{
	// Prepared.
	"freeLargest":   "in the order of the index, with a LIMIT",
	"freeLargestR":  "in the order of the index, with a LIMIT",
	"freeRunsR":     "in the order of the index, with a LIMIT",
	"repeatLargest": "in the order of the index, with a LIMIT",
	"writingRefs":   "its index holds only items not ready",
	"lostBatch":     "its index holds only items not ready",
	// Metrics and tools.
	"Stats":                "metrics: the free runs",
	"PushOutboxSize":       "metrics, once per sweep",
	"OutboxStats":          "metrics, once per sweep",
	"DueReturns":           "tests and tools",
	"DeleteOneTimePrekeys": "the command for a restored database",
	"GrantNameAt":          "a command: the columns of a table",
	"loadSeenDays":         "once, as the post office starts",
	"KTLoadTree":           "the whole tree, once an epoch, for the proofs in between",
	// Once per sweep, or with the deletion of an address.
	"PruneRegistration": "housekeeping: rebinds and closed addresses",
	"DueDeletions":      "housekeeping: the rebinds on hold, for each deletion due",
	"dropOwnerless":     "housekeeping: the hosted domains",
	"deleteAddress":     "a deletion: what waits for the next epoch of the log",
	"disownDomains":     "a deletion: the addresses on hosted domains",
	"HandOverDomain":    "a domain passed on: the rebinds on hold",
	// In the order of the rows, with a LIMIT.
	"KTInbox": "the next to enter the log",
	// Few rows, sorted.
	"DueDomains":          "the hosted domains due for a check",
	"KeyWaits":            "at most maxKeyWaits",
	"KTWitnessEvidenceOf": "bounded per log",
	"addressesOf":         "the addresses one person had",
}

// startFiles run while the post office starts, or in the backup command.
var startFiles = []string{"backup.go", "reconcile.go", "migrate"}

// weakColumns have few values: an index searched by them alone is read
// like a whole table.
var weakColumns = []string{"kind", "state", "class", "remote"}

var planSearch = regexp.MustCompile(`^SEARCH \w+ USING .*\(([^()]*)\)( LEFT-JOIN)?$`)

// readsTooMuch returns the lines of a query plan that read a whole table
// or index, or sort in a temporary b-tree.
func readsTooMuch(plan []string) []string {
	var bad []string
	for _, p := range plan {
		switch m := planSearch.FindStringSubmatch(p); {
		case strings.HasPrefix(p, "SCAN ") && p != "SCAN CONSTANT ROW":
			if smallTables[strings.Fields(p)[1]] == "" {
				bad = append(bad, p)
			}
		case strings.Contains(p, "TEMP B-TREE"):
			bad = append(bad, p)
		case m != nil && !slices.ContainsFunc(strings.Split(m[1], " AND "), func(c string) bool {
			return !slices.Contains(weakColumns, strings.TrimRight(c, "=<>?"))
		}):
			bad = append(bad, p)
		}
	}
	return bad
}

func queryPlan(t *testing.T, s *Store, q string) ([]string, error) {
	t.Helper()
	if strings.Contains(q, unknownPart) {
		return nil, errors.New("a part of it is known only when it runs")
	}
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+q, make([]any, strings.Count(q, "?"))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	return plan, rows.Err()
}

// Every statement of the store finds its rows through an index meant for
// it: none reads a table that grows with people, letters or time, except
// those that scansAllowed names. The prepared ones are taken as they are
// prepared, all others from the source.
func TestQueriesUseIndexes(t *testing.T) {
	s, _, _ := openTest(t)
	used := map[string]bool{}
	check := func(name, q string) error {
		plan, err := queryPlan(t, s, q)
		if err != nil {
			return err
		}
		if bad := readsTooMuch(plan); len(bad) > 0 {
			used[name] = true
			if scansAllowed[name] == "" {
				t.Errorf("%s reads too much: %s\n%s", name, strings.Join(plan, "; "), q)
			}
		}
		return nil
	}
	for _, d := range append(s.ws.defs(), s.rs.defs()...) {
		if err := check(d.name, d.sql); err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
	}
	n := 0
	for _, st := range sourceStatements(t) {
		if st.file == "queries.go" || st.fn == "init" || slices.ContainsFunc(startFiles, func(f string) bool { return strings.HasPrefix(st.file, f) }) {
			continue // checked above, or a migration
		}
		if err := check(st.fn, st.sql); err != nil {
			t.Logf("%s, %s: not checked: %v", st.file, st.fn, err)
			continue
		}
		n++
	}
	if n < 300 {
		t.Errorf("only %d statements found in the source", n)
	}
	for name := range scansAllowed {
		if !used[name] {
			t.Errorf("scansAllowed names %s, which reads no more than it needs", name)
		}
	}
	// The plans above are those of a database without statistics, and so
	// are those in use (queries.go).
	var stats int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE name LIKE 'sqlite_stat%'`).Scan(&stats); err != nil || stats != 0 {
		t.Errorf("the database keeps statistics (%d tables, %v)", stats, err)
	}
}

type sourceStatement struct{ file, fn, sql string }

// unknownPart stands for what is not a constant in a statement.
const unknownPart = "\x00"

// sourceStatements finds the SQL statements written in this package: the
// string literals that begin like one, with the constants in them put in.
func sourceStatements(t *testing.T) []sourceStatement {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]ast.Expr{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok && len(v.Names) == len(v.Values) {
				for i, id := range v.Names {
					consts[id.Name] = v.Values[i]
				}
			}
			return true
		})
	}
	var text func(e ast.Expr) string
	text = func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.BasicLit:
			if s, err := strconv.Unquote(e.Value); err == nil {
				return s
			}
			return e.Value
		case *ast.BinaryExpr:
			return text(e.X) + text(e.Y)
		case *ast.Ident:
			if c := consts[e.Name]; c != nil {
				return text(c)
			}
		case *ast.CallExpr:
			return "1" // strconv.Itoa of a limit
		}
		return unknownPart
	}
	verb := regexp.MustCompile(`^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\s`)
	var out []sourceStatement
	for _, f := range files {
		file := fset.Position(f.Pos()).Filename
		for _, d := range f.Decls {
			fn := ""
			if fd, ok := d.(*ast.FuncDecl); ok {
				fn = fd.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.BasicLit, *ast.BinaryExpr:
				default:
					return true
				}
				q := text(n.(ast.Expr))
				if !verb.MatchString(q) {
					return true
				}
				out = append(out, sourceStatement{file, fn, q})
				return false
			})
		}
	}
	return out
}
