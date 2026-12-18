package store

import (
	"strings"
	"testing"
)

// Every prepared hot query must find its rows through an index: no full
// table scan and no sort in a temporary b-tree.
func TestHotQueriesUseIndexes(t *testing.T) {
	s, _, _ := openTest(t)
	var defs []stmtDef
	defs = append(defs, s.ws.defs()...)
	defs = append(defs, s.rs.defs()...)
	for _, d := range defs {
		args := make([]any, strings.Count(d.sql, "?"))
		rows, err := s.db.Query("EXPLAIN QUERY PLAN "+d.sql, args...)
		if err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		if len(plan) == 0 {
			continue // INSERT, or UPDATE/DELETE planned without a search
		}
		for _, p := range plan {
			fullScan := strings.HasPrefix(p, "SCAN ") && !strings.Contains(p, " USING ")
			if fullScan || strings.Contains(p, "TEMP B-TREE") {
				t.Errorf("%s does not use an index: %s", d.name, strings.Join(plan, "; "))
			}
		}
		t.Logf("%-20s %s", d.name, strings.Join(plan, "; "))
	}
}
