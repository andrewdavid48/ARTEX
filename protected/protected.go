// Package protected holds the hardcoded list of government, military, education
// and intergovernmental domains that ARTEX never targets. It has no setting, no
// database row, no environment variable and no API: the only way to change it
// is to change this file and rebuild. Every target check in the platform (asset
// rules, the target gate, the recording proxy, the SOCKS5 listener) consults it
// before anything else.
package protected

import (
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Hit says why a host is protected.
type Hit struct {
	Host   string // the normalised host that matched
	Suffix string // the protected suffix, e.g. "gov.uk" or "europa.eu"
	Class  string // government | military | education | intergovernmental
}

// Reason is the explanation shown to agents and operators.
func (h Hit) Reason() string {
	return "Matched hardcoded protected-domain rule [" + h.Class + ": " + h.Suffix +
		"]. Government, military, education and intergovernmental domains can never be targeted"
}

// topLevel are TLDs that are protected in full.
var topLevel = map[string]string{
	"gov": "government",
	"mil": "military",
	"edu": "education",
	"int": "intergovernmental",
}

// suffixLabels are labels that mark a protected namespace when they appear
// inside a host's ICANN public suffix (gov.uk, gc.ca, gouv.fr, go.jp, ac.uk,
// k12.ca.us, ...). Only the public-suffix part is read, so go.com or
// government.com are not affected.
var suffixLabels = map[string]string{
	"gov":    "government",
	"govt":   "government",
	"gob":    "government",
	"gub":    "government",
	"gouv":   "government",
	"go":     "government",
	"gv":     "government",
	"gc":     "government",
	"police": "government",
	"mil":    "military",
	"mod":    "military",
	"edu":    "education",
	"ac":     "education",
	"sch":    "education",
	"school": "education",
	"k12":    "education",
}

// registrableLabels are unambiguous words that also mark a protected namespace
// when they are the registrable label just left of the public suffix, which is
// how several provinces and states publish (gov.bc.ca, gouv.qc.ca, gov.on.ca).
var registrableLabels = map[string]string{
	"gov":  "government",
	"govt": "government",
	"gouv": "government",
	"gob":  "government",
	"mil":  "military",
	"edu":  "education",
}

// usFederal are protected second-level names under .us that are not states.
var usFederal = map[string]bool{"fed": true, "nsn": true, "dni": true, "isa": true}

// domains are protected registrable domains in countries and bodies that have no
// government suffix, and well-known bodies outside the protected TLDs. A host is
// protected when it equals one of them or is a subdomain of one.
var domains = map[string]string{
	// European Union
	"europa.eu": "intergovernmental",
	// United Nations system and other intergovernmental bodies on .org
	"un.org": "intergovernmental", "unicef.org": "intergovernmental", "unhcr.org": "intergovernmental",
	"undp.org": "intergovernmental", "unesco.org": "intergovernmental", "wfp.org": "intergovernmental",
	"iaea.org": "intergovernmental", "osce.org": "intergovernmental", "oecd.org": "intergovernmental",
	"imf.org": "intergovernmental", "worldbank.org": "intergovernmental", "opcw.org": "intergovernmental",
	"wto.org": "intergovernmental",
	// United Kingdom (outside gov.uk)
	"mod.uk": "military", "parliament.uk": "government", "nhs.uk": "government", "police.uk": "government",
	// Germany
	"bund.de": "government", "bundesregierung.de": "government", "bundestag.de": "government",
	"bundesrat.de": "government", "bundeswehr.de": "military", "auswaertiges-amt.de": "government",
	// Switzerland
	"admin.ch": "government", "parlament.ch": "government",
	// Netherlands
	"overheid.nl": "government", "rijksoverheid.nl": "government", "government.nl": "government",
	"defensie.nl": "military", "tweedekamer.nl": "government",
	// Belgium
	"belgium.be": "government", "fgov.be": "government", "mil.be": "military",
	// Nordics
	"regeringen.se": "government", "government.se": "government", "riksdagen.se": "government",
	"forsvarsmakten.se": "military",
	"regeringen.dk":     "government", "stm.dk": "government", "ft.dk": "government", "forsvaret.dk": "military",
	"regjeringen.no": "government", "stortinget.no": "government", "forsvaret.no": "military",
	"dep.no": "government", "mil.no": "military",
	"valtioneuvosto.fi": "government", "eduskunta.fi": "government", "puolustusvoimat.fi": "military",
	"stjornarradid.is": "government", "althingi.is": "government",
	// France, Italy, Spain, Ireland
	"elysee.fr": "government", "assemblee-nationale.fr": "government", "senat.fr": "government",
	"governo.it": "government", "gov.it": "government", "difesa.it": "military",
	"camera.it": "government", "senato.it": "government",
	"congreso.es": "government", "senado.es": "government",
	"gov.ie": "government", "oireachtas.ie": "government", "military.ie": "military",
	// Central and Eastern Europe
	"gov.cz": "government", "vlada.cz": "government", "army.cz": "military", "psp.cz": "government",
	"riik.ee": "government", "valitsus.ee": "government", "mil.ee": "military",
	"gov.ru": "government", "government.ru": "government", "kremlin.ru": "government", "mil.ru": "military",
	// Middle East, Asia, Americas
	"idf.il": "military", "muni.il": "government",
	"nic.in": "government",
	"leg.br": "government", "jus.br": "government", "mp.br": "government",
	"bel.tr": "government", "pol.tr": "government", "tsk.tr": "military",
}

var hostProfile = idna.New(idna.MapForLookup())

// Normalize returns the canonical form of a host as written in a URL, a
// host:port, a bare name, or with a wildcard prefix: lower case, no trailing
// dot, no port, no userinfo, percent-decoded, punycode. It returns "" when the
// input has no host.
func Normalize(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if i := strings.Index(h, "://"); i > 0 {
		if u, err := url.Parse(h); err == nil && u.Host != "" {
			h = u.Hostname()
		} else {
			h = h[i+3:]
			if end := strings.IndexAny(h, "/?#"); end >= 0 {
				h = h[:end]
			}
			h = h[strings.LastIndexByte(h, '@')+1:]
		}
	}
	if d, err := url.PathUnescape(h); err == nil {
		h = d
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimLeft(h, ".")
	h = strings.TrimRight(h, ".")
	if h == "" {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return h
	}
	if a, err := hostProfile.ToASCII(h); err == nil && a != "" {
		h = a
	}
	return h
}

// Match reports whether host (in any form Normalize accepts) is protected. IP
// literals never match: the list is name based. Callers block the addresses a
// protected name resolves to by checking the name first.
func Match(host string) (Hit, bool) {
	h := Normalize(host)
	if h == "" {
		return Hit{}, false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return Hit{}, false
	}
	labels := strings.Split(h, ".")
	n := len(labels)
	hit := func(suffix, class string) (Hit, bool) { return Hit{Host: h, Suffix: suffix, Class: class}, true }

	// a. Protected top-level domains.
	if class, ok := topLevel[labels[n-1]]; ok {
		return hit(labels[n-1], class)
	}
	// d. Hardcoded registrable domains (and their subdomains).
	for i := 0; i < n-1; i++ {
		if class, ok := domains[strings.Join(labels[i:], ".")]; ok {
			return hit(strings.Join(labels[i:], "."), class)
		}
	}
	// c. The US state and local namespace (<state>.us, fed.us, ...).
	if n >= 2 && labels[n-1] == "us" {
		second := labels[n-2]
		if usFederal[second] || (len(second) == 2 && n >= 3) {
			return hit(second+".us", "government")
		}
	}
	// b. A protected label inside the ICANN public suffix, or an unambiguous
	// one as the registrable label just left of it.
	suffix, icann := publicsuffix.PublicSuffix(h)
	if !icann {
		return Hit{}, false
	}
	sl := strings.Split(suffix, ".")
	for _, l := range sl[:len(sl)-1] {
		if class, ok := suffixLabels[l]; ok {
			return hit(suffix, class)
		}
	}
	// Only under a regional suffix (bc.ca, qc.ca, ...): gov.com or edu.io are
	// ordinary commercial registrations.
	if reg := n - len(sl) - 1; reg >= 0 && len(sl) >= 2 {
		if class, ok := registrableLabels[labels[reg]]; ok {
			return hit(labels[reg]+"."+suffix, class)
		}
	}
	return Hit{}, false
}

// FindInText returns the first protected host named anywhere in free text, such
// as a shell command line or a tool input: every run of host-name characters
// that contains a dot is read as a host. It catches a bare name (nmap foo.gov)
// that a URL or host:port parser would skip. Unicode letters are kept so an
// internationalised name is read whole.
func FindInText(s string) (Hit, bool) {
	start := -1
	check := func(tok string) (Hit, bool) {
		tok = strings.Trim(tok, ".-_")
		if !strings.Contains(tok, ".") {
			return Hit{}, false
		}
		return Match(tok)
	}
	for i, r := range s {
		hostChar := r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' ||
			r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 0x7f
		if hostChar {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if h, ok := check(s[start:i]); ok {
				return h, true
			}
			start = -1
		}
	}
	if start >= 0 {
		return check(s[start:])
	}
	return Hit{}, false
}
