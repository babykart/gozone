package database

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// FuzzSQLRewrite fuzzes the two SQL-rewriting helpers as one harness:
// splitStatements (statement splitting honouring single-quoted literals and
// "--" line comments) and rebindDollar ('?' -> $N placeholder rewriting with
// the same lexical contract).
//
// splitStatements invariants:
//   - no panic;
//   - every returned statement is trimmed and nonempty.
//
// rebindDollar invariants (checked by assertRebindDollarInvariants):
//   - no panic;
//   - string literals and comments are preserved verbatim, in order;
//   - the output contains no bare '?' outside literals/comments;
//   - placeholders are numbered $1, $2, ... strictly in encounter order, and
//     mapping them back to '?' reproduces the input (checked on inputs
//     without a literal '$', which would be indistinguishable from a
//     placeholder);
//   - the rewrite is idempotent.
//
// Block comments and dollar-quoted strings are documented as UNSUPPORTED by
// splitStatements/rebindDollar; they are included below purely as crash-hunt
// seeds, never as must-parse fixtures.
func FuzzSQLRewrite(f *testing.F) {
	seeds := []string{
		"INSERT INTO users (username, email) VALUES ('a?b', 'c--d');\nUPDATE users SET x = ? WHERE y = ? -- trailing ?\n",
		"SELECT * FROM t WHERE a = 'it''s ?' AND b = ?;",
		"CREATE TABLE t (a INT, b TEXT); CREATE UNIQUE INDEX i ON t(a, b); DROP INDEX i;",
		"SELECT 'unterminated",
		"",
		"SELECT 1 /* block ? ; comment */; SELECT ?", // crash-hunt: block comments unsupported
		"SELECT $$dollar ? quoted$$, ?",              // crash-hunt: dollar-quoting unsupported
		"-- only a comment ? ;\n",
		"INSERT INTO t VALUES ('?;', '?--', 'x''y?')",
		"UPDATE t SET a = ?; UPDATE t SET b = ?; UPDATE t SET c = ?",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		for _, stmt := range splitStatements(input) {
			if stmt == "" {
				t.Fatalf("splitStatements(%q) returned an empty statement", input)
			}
			if stmt != strings.TrimSpace(stmt) {
				t.Fatalf("splitStatements(%q) returned untrimmed statement %q", input, stmt)
			}
		}
		assertRebindDollarInvariants(t, input, rebindDollar(input))
	})
}

// sqlSpans scans SQL text with the same lexical contract as
// splitStatements/rebindDollar (single-quoted strings with ” escaping and
// "--" line comments) and returns the skeleton (the text with every string
// literal and comment removed) plus the verbatim literal/comment spans in
// order. An unterminated quote or comment runs to end of input, matching the
// implementations under test.
func sqlSpans(s string) (skeleton string, spans []string) {
	var sk strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			start := i
			for i < len(s) && s[i] != '\n' {
				i++
			}
			spans = append(spans, s[start:i])
		case c == '\'':
			start := i
			i++
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			spans = append(spans, s[start:i])
		default:
			sk.WriteByte(c)
			i++
		}
	}
	return sk.String(), spans
}

// assertRebindDollarInvariants checks the rebindDollar contract between an
// input query and its rewritten output.
func assertRebindDollarInvariants(t *testing.T, input, out string) {
	t.Helper()
	inCode, inSpans := sqlSpans(input)
	outCode, outSpans := sqlSpans(out)

	// Literals and comments are preserved verbatim, in order.
	if !slices.Equal(inSpans, outSpans) {
		t.Fatalf("rebindDollar(%q): literal/comment spans changed:\nin:  %q\nout: %q", input, inSpans, outSpans)
	}
	// No bare '?' outside literals/comments (comments may legitimately keep
	// theirs — they are spans, not skeleton).
	if strings.Contains(outCode, "?") {
		t.Fatalf("rebindDollar(%q): output skeleton still contains '?': %q", input, outCode)
	}
	// Placeholders are exactly $1..$k in encounter order, and mapping them
	// back to '?' reproduces the input skeleton. Only checked when the input
	// carries no '$' of its own: a literal $N in the input is byte-identical
	// to a rewritten placeholder and would make the mapping ambiguous.
	if !strings.Contains(input, "$") {
		var want strings.Builder
		n := 0
		for i := 0; i < len(inCode); i++ {
			if inCode[i] == '?' {
				n++
				fmt.Fprintf(&want, "$%d", n)
			} else {
				want.WriteByte(inCode[i])
			}
		}
		if outCode != want.String() {
			t.Fatalf("rebindDollar(%q): skeleton mismatch:\n got: %q\nwant: %q", input, outCode, want.String())
		}
	}
	// Idempotence: a second pass over the output changes nothing.
	if again := rebindDollar(out); again != out {
		t.Fatalf("rebindDollar not idempotent on %q:\nfirst:  %q\nsecond: %q", input, out, again)
	}
}

// BenchmarkRebindDollar rewrites a realistic multi-placeholder UPDATE with
// string literals (one carrying a '?' and a '--' inside the quotes) and a
// real "--" comment, built once outside the b.N loop.
func BenchmarkRebindDollar(b *testing.B) {
	query := `UPDATE users SET
		username = ?, email = ?, password_hash = ?, first_name = ?, last_name = ?,
		role = ?, enabled = ?, failed_login_attempts = ?, locked_until = ?,
		password_changed_at = ?, must_change_password = ?, tokens_valid_after = ?,
		manual_lock_until = ?, credential_version = ?, has_local_password = ?
		-- optimistic concurrency: rotate only when the credential counter still matches
		WHERE id = ? AND credential_version = ? AND email_lc = 'sentinel?--not-a-placeholder'`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rebindDollar(query)
	}
}
