package mail

import (
	"strings"
	"testing"
)

// A message shaped like the ones supabase/auth sends through gomail: a single
// text/html part in quoted-printable, with soft line breaks and =3D escapes.
const rawQP = "From: auth@sello.test\r\n" +
	"To: email.otp+1@email.sello.test\r\n" +
	"Subject: Your Magic Link\r\n" +
	"Date: Thu, 26 Nov 2026 12:00:00 +0000\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/html; charset=UTF-8\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"<h2>Your sign-in link</h2>\r\n" +
	"<p><a href=3D\"http://auth.sello.test:9999/verify?token=3D4f1a2b3c4d123456=\r\n" +
	"e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2&amp;type=3Dmagicl=\r\n" +
	"ink&amp;redirect_to=3Dhttp://consent.sello.test:53000\">Sign in</a></p>\r\n" +
	"<p>Code: 482913</p>\r\n"

func TestLinkAndOTPFromQuotedPrintable(t *testing.T) {
	link, err := Link([]byte(rawQP))
	if err != nil {
		t.Fatal(err)
	}
	want := "http://auth.sello.test:9999/verify?token=4f1a2b3c4d123456e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2" +
		"&type=magiclink&redirect_to=http://consent.sello.test:53000"
	if link != want {
		t.Fatalf("link %q", link)
	}
	otp, err := OTP([]byte(rawQP))
	if err != nil || otp != "482913" {
		t.Fatalf("otp %q %v", otp, err)
	}
}

func TestNoOTP(t *testing.T) {
	raw := strings.Replace(rawQP, "<p>Code: 482913</p>", "", 1)
	if otp, err := OTP([]byte(raw)); err == nil {
		t.Fatalf("got otp %q from a message without code", otp)
	}
}
