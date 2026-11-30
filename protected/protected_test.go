package protected

import "testing"

func TestMatch(t *testing.T) {
	blocked := []string{
		// a. protected TLDs, any form
		"whitehouse.gov", "WWW.NASA.GOV.", "https://army.mil/path", "mit.edu:443", "nato.int",
		"*.harvard.edu", "http://user:pw@cia.gov:8443/x", "ed%2Egov", "xn--80ak6aa92e.gov",
		// b. ICANN suffix labels
		"www.gov.uk", "mod.gov.uk", "ox.ac.uk", "canada.gc.ca", "forces.gc.ca", "service-public.gouv.fr",
		"sat.gob.mx", "www.go.jp", "dia.govt.nz", "help.gv.at", "unimelb.edu.au", "www.mil.br",
		"defence.gov.au", "nsw.gov.au", "gov.cn", "tsinghua.edu.cn", "met.police.uk", "x.sch.uk",
		"k12.ca.us", "school.school.nz", "edu.io", "gov",
		// b. registrable label under a regional suffix
		"www2.gov.bc.ca", "gouv.qc.ca", "www.gov.on.ca",
		// c. US state and local namespace
		"ci.boston.ma.us", "state.ca.us", "www.fed.us",
		// d. hardcoded domains
		"ec.europa.eu", "europa.eu", "www.un.org", "bsi.bund.de", "www.admin.ch", "rijksoverheid.nl",
		"www.mod.uk", "www.nhs.uk", "kremlin.ru", "idf.il",
	}
	for _, h := range blocked {
		if _, ok := Match(h); !ok {
			t.Errorf("Match(%q) = false, want protected", h)
		}
	}
	allowed := []string{
		"", "example.com", "government.com", "x.government.com", "go.com", "www.go.com", "gov.com",
		"edutools.io", "mod.io", "ac.com", "google.com", "acme.co.uk", "example.us", "www.example.us",
		"education.com", "10.0.0.1", "2001:db8::1", "[2001:db8::1]:443", "fedex.com",
		"mygov.co", "un.org.example.com", "europa.eu.example.com",
	}
	for _, h := range allowed {
		if hit, ok := Match(h); ok {
			t.Errorf("Match(%q) = %+v, want not protected", h, hit)
		}
	}
}

func TestFindInText(t *testing.T) {
	cases := map[string]bool{
		"nmap -sV foo.gov":                          true,
		"curl -s https://example.com/?next=a.edu":   true,
		"nuclei -u example.com -t cves/":            false,
		"python3 scan.py --target=ox.ac.uk":         true,
		"cat results.txt | grep x.py":               false,
		"echo 'see https://www.gov.uk/foo' && true": true,
		"ffuf -u http://customer.example/FUZZ":      false,
		"dig AAAA whitehouse.gov.":                  true,
	}
	for in, want := range cases {
		if _, got := FindInText(in); got != want {
			t.Errorf("FindInText(%q) = %v, want %v", in, got, want)
		}
	}
}
