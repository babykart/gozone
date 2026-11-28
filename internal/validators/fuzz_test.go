package validators

import (
	"strings"
	"testing"
)

// FuzzSplitLUARawTokens fuzzes the LUA record-content tokenizer
// (splitLUARawTokens), which splits content into space/tab-separated tokens
// while PRESERVING the surrounding double quotes of quoted strings.
//
// Invariants (the function's documented contract):
//   - no panic;
//   - on error the token slice is nil;
//   - a blank input (only spaces/tabs) may return nil/empty tokens without
//     an error; any other successful input yields at least one token;
//   - every token is nonempty;
//   - a quoted token retains its quotes and is never the empty string ""
//     (an empty quoted string is an error);
//   - a bare token contains no space, tab or quote (the scanner errors on a
//     quote glued inside or onto a bare run).
func FuzzSplitLUARawTokens(f *testing.F) {
	seeds := []string{
		`ALL A if qname == "www.example.com." then return "A", { "192.0.2.1" } end`, // quotes glued to punctuation -> error path
		`A "return {'192.0.2.1'}"`,
		`SELF A "if qname:match('www') then return 'A', {'192.0.2.1'} end"`,
		`POOL:eu A "return {'192.0.2.0'}"`,
		`"a\"b"`,                       // escaped quote inside a quoted token
		`a"b`,                          // quote inside a bare token -> error
		`"unterminated`,                // -> error
		`""`,                           // empty quoted string -> error
		`""x`,                          // byte glued after a closing quote -> error
		`a;b;c`,                        // semicolons are ordinary bytes here
		`A "return {'☃.example.com'}"`, // unicode
		"A\t\"script here\"",           // tab separator
		`concat "a" "b"`,               // multiple quoted segments
		``,                             // blank
		"   ",                          // whitespace only
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, content string) {
		tokens, err := splitLUARawTokens(content)
		if err != nil {
			if tokens != nil {
				t.Errorf("splitLUARawTokens(%q) returned error %v and non-nil tokens %q", content, err, tokens)
			}
			return
		}
		for _, tok := range tokens {
			if tok == "" {
				t.Errorf("splitLUARawTokens(%q) produced an empty token", content)
				continue
			}
			if tok[0] == '"' {
				// A quoted token retains both quotes; "" itself is rejected
				// by the scanner, so a surviving quoted token is >= 3 bytes.
				if len(tok) < 3 || tok[len(tok)-1] != '"' {
					t.Errorf("splitLUARawTokens(%q) produced quoted token %q that lost its quotes or is empty", content, tok)
				}
			} else if strings.ContainsAny(tok, " \t\"") {
				t.Errorf("splitLUARawTokens(%q) produced bare token %q containing whitespace or a quote", content, tok)
			}
		}
		if len(tokens) == 0 && strings.Trim(content, " \t") != "" {
			t.Errorf("splitLUARawTokens(%q): non-blank input produced no tokens and no error", content)
		}
	})
}
