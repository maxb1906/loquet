package analyze

import (
	"strings"
	"testing"
	"time"

	"github.com/maxb1906/loquet/internal/collect"
	"github.com/maxb1906/socle/v2/i18n"
	"github.com/maxb1906/socle/v2/report"
)

func codes(fs []report.Finding) map[string]report.Severity {
	m := map[string]report.Severity{}
	for _, f := range fs {
		m[f.Code] = f.Severity
	}
	return m
}

func TestAnalyze(t *testing.T) {
	no, skew := false, 400.0
	s := &collect.State{
		Join:     collect.Join{AzureAD: true, Domain: true, DomainName: "CONTOSO", PRT: &no, TPM: &no, DeviceAuth: "FAILED. Device is either disabled or deleted"},
		Channel:  &collect.Channel{DC: "DC1", Status: "0x5 ERROR_ACCESS_DENIED"},
		Skew:     &skew,
		Lockouts: []collect.Lockout{{User: "jdoe", Source: "PC07", Count: 3}},
		Failures: []collect.Lockout{{User: `CONTOSO\jdoe`, Source: "PC07", Count: 12, Status: "0xc000006a"}},
		Profiles: []collect.Profile{{SID: "S-1-5-21-1", Path: `C:\Users\jdoe`, Bak: true}},
		Creds:    []collect.Cred{{Target: "FILESRV", Domain: true}, {Target: "x", Domain: false}},
		BioSvc:   4,
	}
	fs := Analyze(i18n.For("fr"), s)
	c := codes(fs)
	for k, v := range map[string]report.Severity{
		"loquet.trust.broken": report.SevCritical, "loquet.time.skew": report.SevProblem, "loquet.prt.missing": report.SevProblem,
		"loquet.device.auth": report.SevProblem, "loquet.hello.notpm": report.SevWarning, "loquet.hello.biosvc": report.SevWarning,
		"loquet.lockout.source": report.SevProblem, "loquet.logon.failures": report.SevWarning, "loquet.profile.bak": report.SevProblem,
		"loquet.creds.stale": report.SevWarning,
	} {
		if c[k] != v {
			t.Errorf("%s : %v (attendu %v)", k, c[k], v)
		}
	}
	for _, f := range fs {
		if f.Code == "loquet.logon.failures" && !strings.Contains(f.Title, "mauvais mot de passe") {
			t.Error(f.Title)
		}
		if f.Code == "loquet.creds.stale" && f.Subject != "FILESRV" {
			t.Error(f.Subject)
		}
		if f.Code == "loquet.trust.broken" && (f.Remediation == "" || f.Detail == "") {
			t.Errorf("%+v", f)
		}
	}
}

func TestDCAndOK(t *testing.T) {
	s := &collect.State{Join: collect.Join{Domain: true, DomainName: "CONTOSO"}, Channel: &collect.Channel{Status: "0x51f"},
		Netlogon: []collect.Counted{{ID: 5719, Count: 2, Last: time.Now()}}}
	c := codes(Analyze(i18n.For("nl"), s))
	if c["loquet.dc.unreachable"] != report.SevProblem || len(c) != 1 {
		t.Fatal(c)
	}
	c = codes(Analyze(i18n.For("en"), &collect.State{}))
	if c["loquet.ok"] != report.SevOK || c["loquet.join.none"] != report.SevInfo {
		t.Fatal(c)
	}
	yes := true
	c = codes(Analyze(i18n.For("en"), &collect.State{Join: collect.Join{AzureAD: true, PRT: &yes}, ProfileEv: []collect.Counted{{ID: 1511, Count: 1}}}))
	if c["loquet.profile.temp"] != report.SevProblem || len(c) != 1 {
		t.Fatal(c)
	}
}
