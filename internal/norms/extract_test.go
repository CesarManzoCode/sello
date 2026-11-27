package norms

import (
	"strings"
	"testing"
)

func ids(doc string, ps []para) []string {
	var out []string
	for _, c := range clauses(doc, ps) {
		out = append(out, c.ID)
	}
	return out
}

func TestRFCText(t *testing.T) {
	text := "Abstract\n\n   This document MUST be read.\n\n" +
		"1.  Introduction\n\n   A client MUST register. It MAY wait.\n   The server MUST NOT\n   leak and MUST log.\n\n" +
		"Hardt                        Standards Track                    [Page 1]\n\f\n" +
		"RFC 6749                        OAuth 2.0                   October 2012\n\n\n" +
		"   continued text with no key word.\n\n" +
		"4.1.2.  Authorization Response\n\n   o  \"state\" MUST match,\n      split across\n\n" +
		"Hardt                        Standards Track                    [Page 2]\n\f\n" +
		"RFC 6749                        OAuth 2.0                   October 2012\n\n" +
		"      the page.  Then MUST stop.\n\n" +
		"Appendix A.  Syntax\n\nA.1.  \"client_id\" Syntax\n\n   It MUST be ASCII.\n"
	ps := rfcParagraphs(text)
	got := strings.Join(ids("rfc6749", ps), " ")
	want := "rfc6749:abstract:1 rfc6749:1:1 rfc6749:1:2 rfc6749:4.1.2:1 rfc6749:4.1.2:2 rfc6749:A.1:1"
	if got != want {
		t.Fatalf("ids = %s, want %s", got, want)
	}
	cs := clauses("rfc6749", ps)
	if cs[3].SHA256 != sum([]byte(`o "state" MUST match, split across the page.`)) {
		t.Errorf("sentence across the page break not joined")
	}
	if cs[5].Section != "A.1" || cs[5].Doc != "rfc6749" {
		t.Errorf("clause = %+v", cs[5])
	}
}

func TestHTML(t *testing.T) {
	text := `<html><head><style>p { MUST: x }</style></head><body><h3>Abstract</h3><p>Intro.</p>` +
		`<a name="rfc.section.3.1.2.1"></a><h3>3.1.2.1.&nbsp;Authentication Request</h3>` +
		`<p>Servers MUST support <tt>GET</tt> per <a class='info' href='#RFC7231'>RFC 7231<span> (</span><span class='info'>Fielding, R. MUST.</span><span>)</span></a>. Clients MAY use it.</p>` +
		`<p>The value MUST&nbsp;NOT be empty</p><ul><li>no key word</li></ul>` +
		`<a name="rfc.section.A"></a><h3>Appendix A.&nbsp;Examples</h3><p>It MUST be &ldquo;quoted&rdquo;.</p></body></html>`
	ps := htmlParagraphs(text)
	got := strings.Join(ids("oidc-core", ps), " ")
	want := "oidc-core:3.1.2.1:1 oidc-core:3.1.2.1:2 oidc-core:A:1"
	if got != want {
		t.Fatalf("ids = %s, want %s", got, want)
	}
	if c := clauses("oidc-core", ps)[0]; c.SHA256 != sum([]byte("Servers MUST support GET per RFC 7231.")) {
		t.Errorf("tooltip not dropped")
	}
}

func TestPDFLayout(t *testing.T) {
	text := "  1\n\n 64    Table of Contents\n 65    1 Introduction..........7\n" +
		"220   1 Introduction\n221   Text MUST be read. Not this.\n\n" +
		"228   1.1 Profile Concepts\n229   No key word.\n\n" +
		"254   1.2 Notation\n255   The key words \"MUST\" are as in RFC 2119.\n\n" +
		"256   3 March 2005 is when it MUST hold.\n\n" +
		"271   2 Specification\n280   2.1 Processing Rules\n" +
		"600   If POST is used, the assertion(s) MUST be\n601   signed.\n" +
		"602   The service provider MUST ensure that bearer assertions are not replayed, by\n\n\n" +
		"      saml-profiles-2.0-os                                    15 March 2005\n" +
		"      Copyright © OASIS Open 2005. All Rights Reserved.         Page 20 of 66\n" +
		"603   maintaining the set of used ID values.\n" +
		"604   •   Verify that the attribute MUST NOT be present\n" +
		"605   •   Verify that MUST holds\n" +
		"2211   Appendix A. Acknowledgments\n2212   Nobody MUST.\n"
	ps := pdfParagraphs(text)
	got := strings.Join(ids("saml-profiles", ps), " ")
	want := "saml-profiles:1:1 saml-profiles:1.2:1 saml-profiles:1.2:2 saml-profiles:2.1:1 saml-profiles:2.1:2 " +
		"saml-profiles:2.1:3 saml-profiles:2.1:4 saml-profiles:A:1"
	if got != want {
		t.Fatalf("ids = %s, want %s", got, want)
	}
	cs := clauses("saml-profiles", ps)
	if cs[4].SHA256 != sum([]byte("The service provider MUST ensure that bearer assertions are not replayed, by maintaining the set of used ID values.")) {
		t.Errorf("sentence across the page footer not joined")
	}
}

func TestSentences(t *testing.T) {
	got := sentences(`One, e.g. two. "Three" ends here." Four (five). 4.1.2 is a number.`)
	want := []string{`One, e.g. two.`, `"Three" ends here."`, `Four (five).`, `4.1.2 is a number.`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("sentences = %q, want %q", got, want)
	}
}

func TestMustOnce(t *testing.T) {
	cs := clauses("x", []para{{"2", "It MUST and MUST NOT. MUSTARD is not a key word. must is lower case."}})
	if len(cs) != 1 || cs[0].ID != "x:2:1" {
		t.Fatalf("clauses = %+v", cs)
	}
}
