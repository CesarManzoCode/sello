package norms

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Clause is one sentence with MUST or MUST NOT. Its id is
// <doc>:<section>:<n>, n counted from 1 inside the section; SHA256 is the
// hash of the sentence with its whitespace collapsed to single spaces.
type Clause struct {
	ID      string `json:"id"`
	Doc     string `json:"doc"`
	Section string `json:"section"`
	SHA256  string `json:"sha256"`
}

// para is one paragraph of a document with the section it belongs to.
type para struct {
	section, text string
}

// front is the section of the text before the first heading.
const front = "front"

var must = regexp.MustCompile(`\bMUST\b`)

// Extract reads the cached sources under dir and returns their clauses in
// document order. PDFs go through pdftotext -layout.
func Extract(ctx context.Context, dir string) ([]Clause, error) {
	srcs, err := LoadSources(dir)
	if err != nil {
		return nil, err
	}
	var out []Clause
	for _, s := range srcs {
		path := filepath.Join(dir, "cache", s.File)
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (run sello norms fetch)", s.ID, err)
		}
		if got := sum(b); got != s.SHA256 {
			return nil, fmt.Errorf("%s: sha256 %s, want %s", s.ID, got, s.SHA256)
		}
		var ps []para
		switch filepath.Ext(s.File) {
		case ".txt":
			ps = rfcParagraphs(string(b))
		case ".html":
			ps = htmlParagraphs(string(b))
		case ".pdf":
			text, err := exec.CommandContext(ctx, "pdftotext", "-layout", "-enc", "UTF-8", path, "-").Output()
			if err != nil {
				return nil, fmt.Errorf("%s: pdftotext: %w", s.ID, err)
			}
			ps = pdfParagraphs(string(text))
		default:
			return nil, fmt.Errorf("%s: unknown format %s", s.ID, s.File)
		}
		out = append(out, clauses(s.ID, ps)...)
	}
	return out, nil
}

// WriteClauses writes norms/clauses.json under dir.
func WriteClauses(dir string, cs []Clause) error {
	b, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "clauses.json"), append(b, '\n'), 0o644)
}

// LoadClauses reads norms/clauses.json under dir.
func LoadClauses(dir string) ([]Clause, error) {
	var cs []Clause
	return cs, readJSON(filepath.Join(dir, "clauses.json"), &cs)
}

func clauses(doc string, ps []para) []Clause {
	var out []Clause
	n := map[string]int{}
	for _, p := range ps {
		for _, s := range sentences(p.text) {
			if !must.MatchString(s) {
				continue
			}
			n[p.section]++
			out = append(out, Clause{
				ID:      fmt.Sprintf("%s:%s:%d", doc, p.section, n[p.section]),
				Doc:     doc,
				Section: p.section,
				SHA256:  sum([]byte(s)),
			})
		}
	}
	return out
}

// sentences splits a paragraph at ., ! or ?, optionally followed by closing
// quotes or brackets, when a space and an uppercase letter, digit or opening
// quote or bracket follow.
func sentences(text string) []string {
	text = strings.Join(strings.Fields(text), " ")
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		if c := text[i]; c != '.' && c != '!' && c != '?' {
			continue
		}
		j := i + 1
		for j < len(text) && strings.IndexByte(`"')]`, text[j]) >= 0 {
			j++
		}
		if j+1 >= len(text) || text[j] != ' ' {
			continue
		}
		if r := rune(text[j+1]); unicode.IsUpper(r) || unicode.IsDigit(r) || strings.ContainsRune(`"'([<`, r) {
			out = append(out, text[start:j])
			start = j + 1
			i = j
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

// paragraphs accumulates lines into paragraphs of the current section. A
// blank line ends the paragraph only when more text follows, so a page break
// can cancel it.
type paragraphs struct {
	section string
	lines   []string
	blank   bool
	out     []para
}

func (p *paragraphs) add(line string) {
	if p.blank {
		p.flush()
	}
	p.lines = append(p.lines, line)
}

func (p *paragraphs) flush() {
	if t := strings.Join(strings.Fields(strings.Join(p.lines, " ")), " "); t != "" {
		p.out = append(p.out, para{p.section, t})
	}
	p.lines = nil
	p.blank = false
}

func (p *paragraphs) heading(section string) {
	p.flush()
	p.section = section
}

var (
	rfcHeading = regexp.MustCompile(`^(?:Appendix ([A-Z])|((?:[0-9]+|[A-Z])(?:\.[0-9]+)*))\.\s+\S`)
	rfcFooter  = regexp.MustCompile(`\[Page [0-9]+\]$`)
	nonSlug    = regexp.MustCompile(`[^a-z0-9]+`)
)

// rfcParagraphs reads an RFC or Internet-Draft in plain text. Headings start
// at column 0: numbered ones give the section ("4.1.2", "A.1"), unnumbered
// ones (Abstract, Acknowledgements, Authors' Addresses) a slug of their
// title. The page footer, form feed and running header are dropped so a
// paragraph continues across the page break.
func rfcParagraphs(text string) []para {
	p := paragraphs{section: front}
	skip := 0 // 1 after a footer, 2 after the form feed, 3 after the header
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r ")
		switch {
		case rfcFooter.MatchString(line):
			p.blank = false
			skip = 1
			continue
		case skip == 1 && line == "\f":
			skip = 2
			continue
		case skip == 2:
			skip = 3
			continue
		case skip == 3 && line == "":
			continue
		}
		skip = 0
		switch {
		case line == "":
			p.blank = true
		case line[0] != ' ':
			if m := rfcHeading.FindStringSubmatch(line); m != nil {
				p.heading(m[1] + m[2])
			} else {
				p.heading(strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(line), "-"), "-"))
			}
		default:
			p.add(line)
		}
	}
	p.flush()
	return p.out
}

var (
	htmlAnchor  = regexp.MustCompile(`<a name="rfc\.section\.([0-9A-Z.]+)">`)
	htmlDrop    = regexp.MustCompile(`(?s)<style.*?</style>|<span> ?\(</span><span class='info'>.*?</span><span>\)</span>`)
	htmlBlock   = regexp.MustCompile(`(?i)</?(p|li|dd|dt|dl|ul|ol|br|h[1-6]|tr|td|th|table|pre|div|blockquote)\b[^>]*>`)
	htmlTag     = regexp.MustCompile(`<[^>]*>`)
	blankBreaks = regexp.MustCompile(`\n\s*\n`)
)

// htmlParagraphs reads the xml2rfc HTML of OIDC Core. Each section starts at
// an anchor <a name="rfc.section.N">; block tags end a paragraph, the
// reference tooltips are dropped and entities are decoded.
func htmlParagraphs(text string) []para {
	var out []para
	idx := htmlAnchor.FindAllStringSubmatchIndex(text, -1)
	chunk := func(section, s string) {
		s = htmlDrop.ReplaceAllString(s, "")
		s = htmlBlock.ReplaceAllString(s, "\n\n")
		s = html.UnescapeString(htmlTag.ReplaceAllString(s, ""))
		for _, t := range blankBreaks.Split(s, -1) {
			if t = strings.Join(strings.Fields(t), " "); t != "" {
				out = append(out, para{section, t})
			}
		}
	}
	end := len(text)
	if len(idx) > 0 {
		end = idx[0][0]
	}
	chunk(front, text[:end])
	for i, m := range idx {
		end := len(text)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		chunk(strings.TrimSuffix(text[m[2]:m[3]], "."), text[m[1]:end])
	}
	return out
}

var (
	pdfLine     = regexp.MustCompile(`^\s*([0-9]+)(?:\s+(.*))?$`)
	pdfHeading  = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)\s+[A-Z<]`)
	pdfAppendix = regexp.MustCompile(`^Appendix ([A-Z])\.\s+[A-Z]`)
	pdfFooter   = regexp.MustCompile(`Copyright © OASIS Open|Page [0-9]+ of [0-9]+$|^\s*saml-[a-z]+-2\.0-os\s+[0-9]+ [A-Z][a-z]+ [0-9]{4}$`)
)

// pdfParagraphs reads the output of pdftotext -layout for the OASIS SAML
// specifications, whose lines carry a line number. A numbered line whose text
// is "<n>[.<n>]... Title" and follows the current section in numbering, or
// "Appendix X. Title", is a heading; table of contents lines (dot leaders)
// are not. The page footer is
// dropped so a paragraph continues across the page break, and a bullet starts
// a new paragraph.
func pdfParagraphs(text string) []para {
	p := paragraphs{section: front}
	footer := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r\f ")
		line = strings.TrimLeft(line, "\f")
		if pdfFooter.MatchString(line) {
			p.blank = false
			footer = true
			continue
		}
		if strings.TrimSpace(line) == "" {
			if !footer {
				p.blank = true
			}
			continue
		}
		footer = false
		body := strings.TrimSpace(line)
		if m := pdfLine.FindStringSubmatch(line); m != nil {
			body = m[2]
		}
		if body == "" {
			continue
		}
		if !strings.Contains(body, "....") {
			if h := pdfHeading.FindStringSubmatch(body); h != nil && follows(p.section, h[1]) {
				p.heading(h[1])
				continue
			}
			if h := pdfAppendix.FindStringSubmatch(body); h != nil {
				p.heading(h[1])
				continue
			}
		}
		if strings.HasPrefix(body, "•") {
			p.flush()
		}
		p.add(body)
	}
	p.flush()
	return p.out
}

// follows reports whether section next can come right after cur: the first
// child of cur, or cur or one of its ancestors with the last number plus one.
func follows(cur, next string) bool {
	if cur == front {
		return next == "1"
	}
	if next == cur+".1" {
		return true
	}
	parts := strings.Split(cur, ".")
	for k := len(parts); k >= 1; k-- {
		n, err := strconv.Atoi(parts[k-1])
		if err != nil {
			return false
		}
		if next == strings.Join(append(append([]string{}, parts[:k-1]...), strconv.Itoa(n+1)), ".") {
			return true
		}
	}
	return false
}
