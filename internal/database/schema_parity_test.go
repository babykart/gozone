package database

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// schema_parity_test.go locks the FINAL schema surface produced by the three
// dialect migration lists (sqliteDialect / mysqlDialect / postgresDialect
// Migrations()) so the dialects cannot silently drift apart.
//
// The comparison is FINAL STATE, not accumulated declarations: each dialect's
// migration list is replayed in order through the package's own
// splitStatements (the same splitter the migration runner uses), and every
// statement is folded into a state machine that understands:
//
//   - CREATE TABLE [IF NOT EXISTS] <name> (...): column definitions plus
//     MySQL's inline table constraints (KEY/INDEX/UNIQUE KEY <name> (...) become
//     named indexes on the table); trailing ENGINE/CHARSET clauses are ignored;
//   - DROP TABLE [IF EXISTS] <name> (the table's indexes die with it);
//   - ALTER TABLE <t> RENAME TO <t2> (AS is accepted as a synonym) — this is
//     what makes the SQLite revocation-flow rebuild (create revoked_tokens_new,
//     drop revoked_tokens, rename) converge to a single final table instead of
//     leaving the temporary _new table in the final set;
//   - ALTER TABLE with COMMA-SEPARATED clause lists (MySQL style: ADD COLUMN a,
//     ADD COLUMN b, DROP INDEX x, ADD UNIQUE KEY y ...), split with
//     parenthesis-aware comma handling so DECIMAL(10,2) or an index column list
//     never splits a clause;
//   - CREATE [UNIQUE] INDEX [IF NOT EXISTS] <name> ON <t>;
//   - DROP INDEX [IF EXISTS] <name> [ON <t>] (MySQL qualifies the table,
//     SQLite/PostgreSQL drop by schema-unique name — removed from every table);
//
// Standalone RENAME TABLE, CHANGE [COLUMN], ALTER COLUMN, RENAME
// INDEX/KEY/COLUMN and MySQL's bare "RENAME <new_name>" form have NO
// occurrence in any migration list and are deliberately NOT handled: like any
// unhandled form they fail the test loudly, forcing an extractor update if a
// migration ever introduces one.
//
// Documented extraction decisions (presence semantics, not full SQL):
//
//   - ALTER ... MODIFY [COLUMN] <col> ... validates that <col> already exists
//     in the extracted table (the mirror of ADD COLUMN's name check) without
//     parsing type, charset or collation; ALGORITHM [=] {DEFAULT|INPLACE|COPY}
//     is an execution option with no schema effect and is skipped.
//
//   - Columns are compared by NAME ONLY (presence-not-type): the dialects
//     legitimately spell types differently (INT vs INTEGER vs SERIAL, DATETIME
//     vs TIMESTAMP, TEXT vs MEDIUMTEXT) while carrying the same surface.
//   - Only NAMED indexes are tracked: explicit CREATE INDEX, MySQL inline
//     KEY/INDEX/UNIQUE KEY/UNIQUE INDEX <name>, and ALTER ... ADD [UNIQUE]
//     KEY/INDEX <name>. PRIMARY KEY, FOREIGN KEY and CHECK are never indexes.
//     An UNNAMED UNIQUE table constraint (SQLite/PostgreSQL "UNIQUE (a, b)")
//     is deliberately NOT counted as an index: its implicit index has no
//     cross-dialect stable name, and the uniqueness itself is enforced
//     identically everywhere — the one place this surfaces is recorded in
//     KNOWN_FINAL_STATE_EXCEPTIONS below.
//   - DML (INSERT/UPDATE/DELETE) carries no schema effect and is skipped.
//   - AUTOINCREMENT/AUTO_INCREMENT and other column attributes are ignored:
//     the first word of a column definition is the column name.
//   - A column named "key" (settings.key) collides with MySQL's inline KEY
//     syntax: a quoted first word is always a column, and an unquoted
//     KEY/INDEX whose second word is a column-type name (sqlTypeKeywords) is
//     a column definition, not an inline index.
//   - Identifiers are unquoted (backticks/double quotes stripped) and
//     lowercased; every name in the migration lists is already lowercase.
//
// Any statement form the extractor does not understand fails the test loudly,
// so a new migration construct forces an extractor update instead of silently
// drifting out of the comparison.

// KNOWN_FINAL_STATE_EXCEPTIONS documents the genuine, representation-only
// differences in the final schema surface across dialects. Every entry needs
// a one-line reason; the test fails on any difference NOT listed here, on any
// entry whose recorded presence set no longer matches reality, and on any
// stale entry that matches no extracted difference (keep the map minimal).
var knownFinalStateExceptions = []schemaException{
	{
		kind:      "index",
		table:     "external_identities",
		name:      "uq_external_identities_issuer_subject",
		presentIn: []string{"mysql"},
		reason: "MySQL declares the (issuer, subject) uniqueness as the named " +
			"UNIQUE KEY uq_external_identities_issuer_subject; SQLite and " +
			"PostgreSQL declare the identical UNIQUE (issuer, subject) as an " +
			"unnamed table constraint, which this extractor deliberately does " +
			"not count as a named index. The enforced uniqueness is identical.",
	},
}

// schemaException records one allowed final-state divergence: an entry that
// exists in exactly presentIn (a subset of the dialects, sorted) and is
// representation-only.
type schemaException struct {
	kind      string   // "table", "column" or "index"
	table     string   // owning table ("" for kind "table")
	name      string   // table, column or index name
	presentIn []string // the exact dialects where the entry exists
	reason    string
}

// schemaTable is the final-state surface of one table: the set of column
// names and the set of named indexes.
type schemaTable struct {
	columns map[string]bool
	indexes map[string]bool
}

func newSchemaTable() *schemaTable {
	return &schemaTable{columns: map[string]bool{}, indexes: map[string]bool{}}
}

// schemaState is the replayed final schema of one dialect.
type schemaState struct {
	tables map[string]*schemaTable
}

func newSchemaState() *schemaState {
	return &schemaState{tables: map[string]*schemaTable{}}
}

// table returns the named table, creating an empty entry when absent so the
// extractor stays total on out-of-order fixtures; the cross-dialect
// comparison is what catches real drift.
func (st *schemaState) table(name string) *schemaTable {
	t, ok := st.tables[name]
	if !ok {
		t = newSchemaTable()
		st.tables[name] = t
	}
	return t
}

func (st *schemaState) renameTable(oldName, newName string) {
	oldName = strings.ToLower(oldName)
	newName = strings.ToLower(newName)
	t := st.table(oldName)
	delete(st.tables, oldName)
	st.tables[newName] = t
}

func (st *schemaState) totalColumns() int {
	n := 0
	for _, t := range st.tables {
		n += len(t.columns)
	}
	return n
}

func (st *schemaState) totalIndexes() int {
	n := 0
	for _, t := range st.tables {
		n += len(t.indexes)
	}
	return n
}

// extractFinalSchema replays one dialect's migration list, in order, through
// the package's own splitStatements, folding every statement into the final
// schema state.
func extractFinalSchema(d Dialect) (*schemaState, error) {
	st := newSchemaState()
	for i, migration := range d.Migrations() {
		for _, stmt := range splitStatements(migration) {
			if err := st.applyStatement(stmt); err != nil {
				return nil, fmt.Errorf("migration #%d: %w", i, err)
			}
		}
	}
	return st, nil
}

// applyStatement folds one migration statement into the final state.
func (st *schemaState) applyStatement(stmt string) error {
	w, pos := sqlWord(stmt, 0)
	switch strings.ToUpper(w) {
	case "CREATE":
		w2, pos2 := sqlWord(stmt, pos)
		switch strings.ToUpper(w2) {
		case "TABLE":
			return st.applyCreateTable(stmt, pos2)
		case "UNIQUE", "INDEX":
			return st.applyCreateIndex(stmt, pos)
		}
		return fmt.Errorf("unhandled CREATE statement: %s", firstLine(stmt))
	case "ALTER":
		w2, pos2 := sqlWord(stmt, pos)
		if !strings.EqualFold(w2, "TABLE") {
			return fmt.Errorf("unhandled ALTER statement: %s", firstLine(stmt))
		}
		return st.applyAlterTable(stmt, pos2)
	case "DROP":
		w2, pos2 := sqlWord(stmt, pos)
		switch strings.ToUpper(w2) {
		case "TABLE":
			name, _ := sqlWord(stmt, skipIfNotExists(stmt, pos2))
			delete(st.tables, strings.ToLower(name))
			return nil
		case "INDEX":
			return st.applyDropIndex(stmt, pos2)
		}
		return fmt.Errorf("unhandled DROP statement: %s", firstLine(stmt))
	case "INSERT", "UPDATE", "DELETE":
		// DML: no schema effect (backfills, orphan cleanup, table-rebuild
		// copies).
		return nil
	default:
		return fmt.Errorf("unhandled statement: %s", firstLine(stmt))
	}
}

func (st *schemaState) applyCreateTable(s string, pos int) error {
	name, pos := sqlWord(s, skipIfNotExists(s, pos))
	name = strings.ToLower(name)
	open := strings.IndexByte(s[pos:], '(')
	if open < 0 {
		return fmt.Errorf("CREATE TABLE %s: no column list", name)
	}
	open += pos
	closeIdx := matchingParen(s, open)
	if closeIdx < 0 {
		return fmt.Errorf("CREATE TABLE %s: unbalanced parentheses", name)
	}
	// CREATE TABLE IF NOT EXISTS on an existing table is a no-op in SQL:
	// keep the already-recorded definition.
	if _, exists := st.tables[name]; exists {
		return nil
	}
	tbl := newSchemaTable()
	for _, elem := range splitTopLevelCommas(s[open+1 : closeIdx]) {
		tbl.applyCreateTableElement(elem)
	}
	st.tables[name] = tbl
	return nil
}

// sqlTypeKeywords disambiguates a column named "key"/"index" from MySQL's
// inline-index syntax: an unquoted KEY/INDEX element whose second word is a
// column-type name is a column definition ("key VARCHAR(255) ..."), while
// inline-index syntax names the index there ("KEY idx_name (col)") and an
// index name is never a bare type.
var sqlTypeKeywords = map[string]bool{
	"VARCHAR": true, "CHAR": true, "TEXT": true, "TINYTEXT": true, "MEDIUMTEXT": true, "LONGTEXT": true,
	"INT": true, "INTEGER": true, "BIGINT": true, "SMALLINT": true, "TINYINT": true, "MEDIUMINT": true,
	"SERIAL": true, "BIGSERIAL": true, "DECIMAL": true, "NUMERIC": true, "FLOAT": true, "DOUBLE": true, "REAL": true,
	"DATETIME": true, "TIMESTAMP": true, "DATE": true, "TIME": true, "YEAR": true,
	"BOOLEAN": true, "BOOL": true, "BLOB": true, "BYTEA": true, "JSON": true, "JSONB": true, "UUID": true,
}

// applyCreateTableElement folds one comma-separated element of a CREATE TABLE
// body into the table: a column definition or a table constraint.
func (t *schemaTable) applyCreateTableElement(elem string) {
	trimmed := strings.TrimSpace(elem)
	if trimmed == "" {
		return
	}
	w1, pos := sqlWord(elem, 0)
	// A quoted first word is always a column name: reserved words used as
	// identifiers must be quoted (settings.`key` on MySQL), while the
	// table-constraint keywords are never quoted in the migration lists.
	if trimmed[0] == '`' || trimmed[0] == '"' {
		t.columns[strings.ToLower(w1)] = true
		return
	}
	switch strings.ToUpper(w1) {
	case "PRIMARY", "FOREIGN", "CHECK", "CONSTRAINT":
		// Table constraints that are not indexes.
	case "UNIQUE":
		w2, pos2 := sqlWord(elem, pos)
		if strings.EqualFold(w2, "KEY") || strings.EqualFold(w2, "INDEX") {
			name, _ := sqlWord(elem, pos2)
			t.indexes[strings.ToLower(name)] = true
		}
		// An unnamed UNIQUE (...) table constraint is deliberately NOT
		// counted as an index (file header).
	case "KEY", "INDEX":
		name, _ := sqlWord(elem, pos)
		if name == "" || sqlTypeKeywords[strings.ToUpper(name)] {
			// An unquoted column named "key"/"index" followed by its type
			// (settings.key TEXT on SQLite, key VARCHAR(255) on PostgreSQL),
			// not MySQL's inline-index syntax.
			t.columns[strings.ToLower(w1)] = true
			return
		}
		t.indexes[strings.ToLower(name)] = true
	default:
		t.columns[strings.ToLower(w1)] = true
	}
}

func (st *schemaState) applyCreateIndex(s string, pos int) error {
	w, pos := sqlWord(s, pos)
	if strings.EqualFold(w, "UNIQUE") {
		w, pos = sqlWord(s, pos)
	}
	if !strings.EqualFold(w, "INDEX") {
		return fmt.Errorf("unhandled CREATE statement: %s", firstLine(s))
	}
	name, pos := sqlWord(s, skipIfNotExists(s, pos))
	on, pos := sqlWord(s, pos)
	if !strings.EqualFold(on, "ON") {
		return fmt.Errorf("CREATE INDEX %s: missing ON: %s", name, firstLine(s))
	}
	table, _ := sqlWord(s, pos)
	if name == "" || table == "" {
		return fmt.Errorf("unparseable CREATE INDEX statement: %s", firstLine(s))
	}
	st.table(strings.ToLower(table)).indexes[strings.ToLower(name)] = true
	return nil
}

func (st *schemaState) applyDropIndex(s string, pos int) error {
	name, pos := sqlWord(s, skipIfNotExists(s, pos))
	name = strings.ToLower(name)
	// MySQL qualifies the table ("DROP INDEX x ON t"); SQLite/PostgreSQL drop
	// by (schema-unique) name alone, so the name is removed from every table
	// that carries it.
	w, pos2 := sqlWord(s, pos)
	if strings.EqualFold(w, "ON") {
		table, _ := sqlWord(s, pos2)
		if t, ok := st.tables[strings.ToLower(table)]; ok {
			delete(t.indexes, name)
		}
		return nil
	}
	for _, t := range st.tables {
		delete(t.indexes, name)
	}
	return nil
}

func (st *schemaState) applyAlterTable(s string, pos int) error {
	name, pos := sqlWord(s, pos)
	name = strings.ToLower(name)
	for _, clause := range splitTopLevelCommas(s[pos:]) {
		var err error
		name, err = st.applyAlterClause(name, strings.TrimSpace(clause))
		if err != nil {
			return fmt.Errorf("ALTER TABLE %s: %w", name, err)
		}
	}
	return nil
}

// applyAlterClause folds one comma-separated ALTER TABLE clause into the
// state and returns the (possibly renamed) table name.
func (st *schemaState) applyAlterClause(name, clause string) (string, error) {
	if clause == "" {
		return name, nil
	}
	tbl := st.table(name)
	w1, pos := sqlWord(clause, 0)
	if upper := strings.ToUpper(w1); upper == "ALGORITHM" || strings.HasPrefix(upper, "ALGORITHM=") {
		// ALGORITHM [=] {DEFAULT | INPLACE | COPY}: execution option, no
		// schema effect (sqlWord keeps the unspaced ALGORITHM=COPY as one word).
		return name, nil
	}
	switch strings.ToUpper(w1) {
	case "ADD":
		w2, pos2 := sqlWord(clause, pos)
		switch strings.ToUpper(w2) {
		case "COLUMN":
			col, _ := sqlWord(clause, skipIfNotExists(clause, pos2))
			if col == "" {
				return name, fmt.Errorf("unparseable ADD COLUMN clause: %s", clause)
			}
			tbl.columns[strings.ToLower(col)] = true
		case "KEY", "INDEX":
			idx, _ := sqlWord(clause, pos2)
			if idx == "" {
				return name, fmt.Errorf("unparseable ADD INDEX clause: %s", clause)
			}
			tbl.indexes[strings.ToLower(idx)] = true
		case "UNIQUE":
			w3, pos3 := sqlWord(clause, pos2)
			if !strings.EqualFold(w3, "KEY") && !strings.EqualFold(w3, "INDEX") {
				return name, fmt.Errorf("unhandled ADD UNIQUE clause: %s", clause)
			}
			idx, _ := sqlWord(clause, pos3)
			if idx == "" {
				return name, fmt.Errorf("unparseable ADD UNIQUE clause: %s", clause)
			}
			tbl.indexes[strings.ToLower(idx)] = true
		case "CONSTRAINT", "FOREIGN", "PRIMARY", "CHECK":
			// Not indexes (file header).
		default:
			// MySQL allows ADD <col> <type> without the COLUMN keyword.
			tbl.columns[strings.ToLower(w2)] = true
		}
		return name, nil
	case "DROP":
		w2, pos2 := sqlWord(clause, pos)
		switch strings.ToUpper(w2) {
		case "COLUMN":
			col, _ := sqlWord(clause, skipIfNotExists(clause, pos2))
			delete(tbl.columns, strings.ToLower(col))
		case "KEY", "INDEX":
			idx, _ := sqlWord(clause, pos2)
			delete(tbl.indexes, strings.ToLower(idx))
		case "CONSTRAINT", "FOREIGN", "PRIMARY", "CHECK":
			// Not indexes.
		default:
			// MySQL allows DROP <col> without the COLUMN keyword.
			delete(tbl.columns, strings.ToLower(w2))
		}
		return name, nil
	case "MODIFY":
		w2, pos2 := sqlWord(clause, pos)
		col := w2
		if strings.EqualFold(w2, "COLUMN") {
			col, _ = sqlWord(clause, pos2)
		}
		if col == "" {
			return name, fmt.Errorf("unparseable MODIFY clause: %s", clause)
		}
		key := strings.ToLower(col)
		if !tbl.columns[key] {
			return name, fmt.Errorf("MODIFY unknown column %s.%s", name, key)
		}
		// Presence-neutral: type/collation/attribute changes do not alter
		// the column/index presence surface.
		return name, nil
	case "RENAME":
		w2, pos2 := sqlWord(clause, pos)
		switch strings.ToUpper(w2) {
		case "TO", "AS":
			newName, _ := sqlWord(clause, pos2)
			if newName == "" {
				return name, fmt.Errorf("unparseable RENAME clause: %s", clause)
			}
			st.renameTable(name, newName)
			return strings.ToLower(newName), nil
		default:
			// RENAME INDEX/KEY/COLUMN and MySQL's bare "RENAME <new_name>"
			// form occur in no migration list and stay unhandled on purpose
			// (file header).
			return name, fmt.Errorf("unhandled RENAME clause: %s", clause)
		}
	default:
		return name, fmt.Errorf("unhandled ALTER clause: %s", clause)
	}
}

// sqlWord reads the next word of s at or after pos, skipping ASCII
// whitespace. A backtick- or double-quote-quoted identifier is unwrapped.
// Bare words end at whitespace or one of ( ) ,. The returned position is just
// past the word.
func sqlWord(s string, pos int) (string, int) {
	for pos < len(s) && isSQLSpace(s[pos]) {
		pos++
	}
	if pos >= len(s) {
		return "", pos
	}
	if s[pos] == '`' || s[pos] == '"' {
		q := s[pos]
		end := strings.IndexByte(s[pos+1:], q)
		if end < 0 {
			return s[pos+1:], len(s)
		}
		return s[pos+1 : pos+1+end], pos + end + 2
	}
	start := pos
	for pos < len(s) {
		switch s[pos] {
		case ' ', '\t', '\n', '\r', '(', ')', ',':
			return s[start:pos], pos
		}
		pos++
	}
	return s[start:pos], pos
}

func isSQLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// skipIfNotExists consumes an optional "IF [NOT] EXISTS" word sequence and
// returns the position after it; when no IF is present the position is
// unchanged.
func skipIfNotExists(s string, pos int) int {
	w, p := sqlWord(s, pos)
	if !strings.EqualFold(w, "IF") {
		return pos
	}
	w, p = sqlWord(s, p) // NOT or EXISTS
	if strings.EqualFold(w, "NOT") {
		_, p = sqlWord(s, p) // EXISTS
	}
	return p
}

// splitTopLevelCommas splits s on commas that sit at parenthesis depth zero,
// outside single-quoted strings and backtick-quoted identifiers. Commas
// inside column definitions (DECIMAL(10,2), index column lists) are not
// separators.
func splitTopLevelCommas(s string) []string {
	var (
		parts []string
		start int
		depth int
		quote byte // 0, '\'' or '`'
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch c {
		case '\'', '`':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// matchingParen returns the index of the ')' matching the '(' at open, or
// -1. Single-quoted strings are skipped so a paren inside a literal does not
// count.
func matchingParen(s string, open int) int {
	depth := 0
	inString := false
	for i := open; i < len(s); i++ {
		c := s[i]
		if inString {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inString = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inString = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// schemaDiff is one (kind, table, name) entry whose presence differs across
// dialects.
type schemaDiff struct {
	kind    string
	table   string
	name    string
	present []string // dialects where the entry exists
	absent  []string // dialects where it does not
}

func (d schemaDiff) String() string {
	if d.kind == "table" {
		return fmt.Sprintf("table %s", d.name)
	}
	return fmt.Sprintf("%s %s.%s", d.kind, d.table, d.name)
}

// collectSchemaDiffs computes every (kind, table, name) entry that exists in
// some but not all dialects.
func collectSchemaDiffs(states map[string]*schemaState, dialectNames []string) []schemaDiff {
	type entry struct{ kind, table, name string }
	presence := map[entry]map[string]bool{}
	add := func(kind, table, name, dialect string) {
		e := entry{kind, table, name}
		if presence[e] == nil {
			presence[e] = map[string]bool{}
		}
		presence[e][dialect] = true
	}
	for _, d := range dialectNames {
		for tname, tbl := range states[d].tables {
			add("table", "", tname, d)
			for col := range tbl.columns {
				add("column", tname, col, d)
			}
			for idx := range tbl.indexes {
				add("index", tname, idx, d)
			}
		}
	}
	var diffs []schemaDiff
	for e, present := range presence {
		if len(present) == len(dialectNames) {
			continue // uniform: present in every dialect
		}
		diff := schemaDiff{kind: e.kind, table: e.table, name: e.name}
		for _, d := range dialectNames {
			if present[d] {
				diff.present = append(diff.present, d)
			} else {
				diff.absent = append(diff.absent, d)
			}
		}
		diffs = append(diffs, diff)
	}
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].kind != diffs[j].kind {
			return diffs[i].kind < diffs[j].kind
		}
		if diffs[i].table != diffs[j].table {
			return diffs[i].table < diffs[j].table
		}
		return diffs[i].name < diffs[j].name
	})
	return diffs
}

func sortedStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSchemaParityAcrossDialects(t *testing.T) {
	dialects := map[string]Dialect{
		"sqlite":   &sqliteDialect{},
		"mysql":    &mysqlDialect{},
		"postgres": &postgresDialect{},
	}
	dialectNames := []string{"mysql", "postgres", "sqlite"} // sorted, for stable output

	states := make(map[string]*schemaState, len(dialects))
	for name, d := range dialects {
		st, err := extractFinalSchema(d)
		if err != nil {
			t.Fatalf("extract %s schema: %v", name, err)
		}
		states[name] = st
		t.Logf("%-9s final schema: %d tables, %d columns, %d named indexes",
			name, len(st.tables), st.totalColumns(), st.totalIndexes())
	}

	// Sanity anchor: if the extractor silently produced empty states the
	// comparison below would pass vacuously. Every dialect must carry the
	// users table with its core columns.
	for name, st := range states {
		users := st.tables["users"]
		if users == nil {
			t.Fatalf("%s: extractor produced no users table — extractor broken", name)
		}
		for _, col := range []string{"id", "username", "email"} {
			if !users.columns[col] {
				t.Fatalf("%s: users.%s missing — extractor broken", name, col)
			}
		}
	}

	diffs := collectSchemaDiffs(states, dialectNames)
	used := make([]bool, len(knownFinalStateExceptions))
	for _, diff := range diffs {
		matched := false
		for i, ex := range knownFinalStateExceptions {
			if ex.kind != diff.kind || ex.table != diff.table || ex.name != diff.name {
				continue
			}
			matched = true
			used[i] = true
			if !stringSlicesEqual(sortedStrings(ex.presentIn), diff.present) {
				t.Errorf("KNOWN_FINAL_STATE_EXCEPTIONS[%d] (%s): documented presence %v but extracted presence is %v — investigate the drift or update the exception",
					i, diff, sortedStrings(ex.presentIn), diff.present)
			} else {
				t.Logf("known representation-only difference: %s present only in %v — %s",
					diff, ex.presentIn, ex.reason)
			}
		}
		if !matched {
			t.Errorf("schema drift: %s present in %v, missing in %v — not in KNOWN_FINAL_STATE_EXCEPTIONS",
				diff, diff.present, diff.absent)
		}
	}
	for i, ex := range knownFinalStateExceptions {
		if !used[i] {
			t.Errorf("KNOWN_FINAL_STATE_EXCEPTIONS[%d] (%s %s.%s) matched no extracted difference — the schemas converged or the entry is stale; remove it",
				i, ex.kind, ex.table, ex.name)
		}
	}
}

// assertNameSet fails the test when got does not equal exactly want.
func assertNameSet(t *testing.T, label string, got map[string]bool, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: got %v, want exactly %v", label, got, want)
		return
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("%s: missing %q (got %v)", label, w, got)
		}
	}
}

// TestSchemaExtractor_SQLiteRevokedTokensRebuild self-checks the extractor
// against the SQLite revocation-flow rebuild pattern: create-new / copy /
// drop-old / rename must converge to a single final table — the temporary
// _new table must NOT appear in the final set, and the index created after
// the rename must land on the renamed table.
func TestSchemaExtractor_SQLiteRevokedTokensRebuild(t *testing.T) {
	const migrations = `
CREATE TABLE revoked_tokens (
	jti TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	expires_at DATETIME NOT NULL,
	revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens(expires_at);
DELETE FROM revoked_tokens WHERE user_id NOT IN (SELECT id FROM users);
CREATE TABLE revoked_tokens_new (
	jti TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	expires_at DATETIME NOT NULL,
	revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
INSERT INTO revoked_tokens_new (jti, user_id, expires_at, revoked_at) SELECT jti, user_id, expires_at, revoked_at FROM revoked_tokens;
DROP TABLE revoked_tokens;
ALTER TABLE revoked_tokens_new RENAME TO revoked_tokens;
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens(expires_at)`

	st := newSchemaState()
	for _, stmt := range splitStatements(migrations) {
		if err := st.applyStatement(stmt); err != nil {
			t.Fatalf("apply %q: %v", stmt, err)
		}
	}

	if _, ok := st.tables["revoked_tokens_new"]; ok {
		t.Errorf("temporary revoked_tokens_new leaked into the final table set")
	}
	tbl := st.tables["revoked_tokens"]
	if tbl == nil {
		t.Fatalf("final revoked_tokens table missing (tables: %v)", st.tables)
	}
	assertNameSet(t, "revoked_tokens columns", tbl.columns, "jti", "user_id", "expires_at", "revoked_at")
	assertNameSet(t, "revoked_tokens indexes", tbl.indexes, "idx_revoked_tokens_expires_at")
}

// TestSchemaExtractor_MySQLMultiClauseAlter self-checks the MySQL-style
// comma-separated ALTER clause list: multiple ADD/DROP clauses in one
// statement, with commas inside parenthesized definitions (DECIMAL(10,2),
// the index column list) never acting as clause separators.
func TestSchemaExtractor_MySQLMultiClauseAlter(t *testing.T) {
	const migrations = `
CREATE TABLE users (
	id INT AUTO_INCREMENT PRIMARY KEY,
	name VARCHAR(255),
	KEY idx_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
ALTER TABLE users ADD COLUMN a INT, ADD COLUMN b DECIMAL(10,2), DROP INDEX idx_name, ADD UNIQUE KEY uq_b (b)`

	st := newSchemaState()
	for _, stmt := range splitStatements(migrations) {
		if err := st.applyStatement(stmt); err != nil {
			t.Fatalf("apply %q: %v", stmt, err)
		}
	}

	tbl := st.tables["users"]
	if tbl == nil {
		t.Fatalf("users table missing (tables: %v)", st.tables)
	}
	assertNameSet(t, "users columns", tbl.columns, "id", "name", "a", "b")
	assertNameSet(t, "users indexes", tbl.indexes, "uq_b")
}

// TestSchemaExtractor_MySQLModifyCollationAndAlgorithm self-checks the
// presence-neutral handling of MySQL's MODIFY [COLUMN] (type/collation
// changes, including a STORED generated column) and ALGORITHM=COPY: the
// column and index sets must be untouched, and MODIFY on an unknown column
// must fail loudly.
func TestSchemaExtractor_MySQLModifyCollationAndAlgorithm(t *testing.T) {
	const migrations = `
CREATE TABLE external_identities (
	id INT AUTO_INCREMENT PRIMARY KEY,
	issuer VARCHAR(255) NOT NULL,
	subject VARCHAR(255) NOT NULL,
	UNIQUE KEY uq_external_identities_issuer_subject (issuer, subject)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE zone_groups (
	id INT AUTO_INCREMENT PRIMARY KEY,
	name VARCHAR(255) NOT NULL,
	UNIQUE KEY uq_zone_groups_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE users (
	id INT AUTO_INCREMENT PRIMARY KEY,
	email VARCHAR(255) NOT NULL UNIQUE,
	email_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(email)) STORED,
	UNIQUE KEY idx_users_email_lc (email_lc)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
ALTER TABLE external_identities MODIFY issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, MODIFY subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
ALTER TABLE zone_groups MODIFY COLUMN name VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
ALTER TABLE users MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, MODIFY email_lc VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (LOWER(email)) STORED, ALGORITHM=COPY;
ALTER TABLE users ALGORITHM INPLACE, MODIFY COLUMN email_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(email)) STORED`

	st := newSchemaState()
	for _, stmt := range splitStatements(migrations) {
		if err := st.applyStatement(stmt); err != nil {
			t.Fatalf("apply %q: %v", stmt, err)
		}
	}

	assertNameSet(t, "external_identities columns", st.tables["external_identities"].columns, "id", "issuer", "subject")
	assertNameSet(t, "external_identities indexes", st.tables["external_identities"].indexes, "uq_external_identities_issuer_subject")
	assertNameSet(t, "zone_groups columns", st.tables["zone_groups"].columns, "id", "name")
	assertNameSet(t, "zone_groups indexes", st.tables["zone_groups"].indexes, "uq_zone_groups_name")
	assertNameSet(t, "users columns", st.tables["users"].columns, "id", "email", "email_lc")
	assertNameSet(t, "users indexes", st.tables["users"].indexes, "idx_users_email_lc")

	for _, bad := range []string{
		"ALTER TABLE users MODIFY nonexistent VARCHAR(255)",
		"ALTER TABLE users MODIFY COLUMN nonexistent VARCHAR(255)",
		"ALTER TABLE users MODIFY",
	} {
		if err := st.applyStatement(bad); err == nil {
			t.Errorf("expected error for %q, got nil", bad)
		}
	}
}
