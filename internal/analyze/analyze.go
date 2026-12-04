// Package analyze tire les constats du relevé d'authentification et de session.
package analyze

import (
	"strconv"
	"strings"

	"github.com/maxb1906/loquet/internal/collect"
	"github.com/maxb1906/loquet/internal/kit"
	_ "github.com/maxb1906/loquet/internal/loc" // catalogues
	"github.com/maxb1906/socle/v2/i18n"
	"github.com/maxb1906/socle/v2/report"
)

// Seuils.
const (
	SkewWarn    = 60.0  // s
	SkewProblem = 240.0 // s (Kerberos tolère 300 s par défaut)
	FailWarn    = 10
)

// Explications des sous-statuts 4625 connus (clé loquet.status.<code>).
var knownStatus = map[string]bool{"0xc000006a": true, "0xc0000064": true, "0xc0000234": true, "0xc0000072": true,
	"0xc000006f": true, "0xc0000070": true, "0xc0000071": true, "0xc0000193": true, "0xc0000133": true, "0xc000015b": true}

func status(l i18n.Localizer, s string) string {
	if knownStatus[s] {
		return l.T("loquet.status." + s)
	}
	return s
}

// Analyze renvoie les constats.
func Analyze(l i18n.Localizer, s *collect.State) []report.Finding {
	f := &kit.Finder{L: l, Source: "loquet"}
	j := s.Join
	ev := map[int]collect.Counted{}
	for _, c := range s.Netlogon {
		ev[c.ID] = c
	}
	if c := s.Channel; c != nil && !c.OK {
		if c.DC == "" {
			x := f.Add("loquet.dc.unreachable", report.SevProblem, "loquet.f.dc", j.DomainName)
			x.Evidence = map[string]string{"nltest": c.Status}
		} else {
			x := f.Add("loquet.trust.broken", report.SevCritical, "loquet.f.trust", c.Status)
			x.Subject = c.DC
		}
	} else if ev[3210].Count > 0 || ev[5722].Count > 0 || ev[5805].Count > 0 {
		f.Add("loquet.trust.broken", report.SevWarning, "loquet.f.trust.events", ev[3210].Count+ev[5722].Count+ev[5805].Count)
	}
	if c := ev[5719]; c.Count > 0 && (s.Channel == nil || s.Channel.OK) {
		f.Add("loquet.dc.unreachable", report.SevWarning, "loquet.f.dc.events", c.Count, c.Last.Local().Format("2006-01-02 15:04"))
	}
	if s.Skew != nil {
		switch {
		case *s.Skew >= SkewProblem:
			f.Add("loquet.time.skew", report.SevProblem, "loquet.f.skew", strconv.FormatFloat(*s.Skew, 'f', 1, 64))
		case *s.Skew >= SkewWarn:
			f.Add("loquet.time.skew", report.SevWarning, "loquet.f.skew", strconv.FormatFloat(*s.Skew, 'f', 1, 64))
		}
	}
	if j.Domain && strings.Contains(strings.ToLower(s.TimeSource), "local cmos clock") {
		f.Add("loquet.time.source", report.SevWarning, "loquet.f.timesource")
	}
	if j.AzureAD && s.Join.PRT != nil && !*s.Join.PRT {
		x := f.Add("loquet.prt.missing", report.SevProblem, "loquet.f.prt")
		if j.Diagnostics != "" {
			x.Evidence = map[string]string{"dsregcmd": j.Diagnostics}
		}
	}
	if j.AzureAD && j.DeviceAuth != "" && !strings.EqualFold(j.DeviceAuth, "SUCCESS") {
		f.Add("loquet.device.auth", report.SevProblem, "loquet.f.deviceauth", j.DeviceAuth)
	}
	if j.AzureAD && j.TPM != nil && !*j.TPM {
		f.Add("loquet.hello.notpm", report.SevWarning, "loquet.f.notpm")
	}
	if s.HelloErrs > 0 {
		f.Add("loquet.hello.errors", report.SevWarning, "loquet.f.hello", s.HelloErrs)
	}
	if s.BioSvc == 4 {
		f.Add("loquet.hello.biosvc", report.SevWarning, "loquet.f.biosvc")
	}
	for _, lk := range s.Lockouts {
		x := f.Add("loquet.lockout.source", report.SevProblem, "loquet.f.lockout", lk.User, lk.Count, lk.Source)
		x.Subject = lk.User
	}
	for i, fl := range s.Failures {
		if i >= 5 || fl.Count < FailWarn {
			break
		}
		x := f.Add("loquet.logon.failures", report.SevWarning, "loquet.f.failures", fl.User, fl.Count, fl.Source, status(l, fl.Status))
		x.Subject = fl.User
	}
	profiles(f, s)
	stale := len(s.Lockouts) > 0 || (len(s.Failures) > 0 && s.Failures[0].Count >= FailWarn)
	var domCreds []string
	for _, c := range s.Creds {
		if c.Domain {
			domCreds = append(domCreds, c.Target)
		}
	}
	if stale && len(domCreds) > 0 {
		x := f.Add("loquet.creds.stale", report.SevWarning, "loquet.f.creds", len(domCreds))
		x.Subject = strings.Join(domCreds, ", ")
	}
	if !j.Domain && !j.AzureAD && !j.Workplace {
		f.Add("loquet.join.none", report.SevInfo, "loquet.f.nojoin")
	}
	if len(f.Out) == 0 || allInfo(f.Out) {
		f.Add("loquet.ok", report.SevOK, "loquet.f.ok")
	}
	return f.Out
}

func allInfo(fs []report.Finding) bool {
	for _, x := range fs {
		if x.Severity != report.SevInfo {
			return false
		}
	}
	return true
}

func profiles(f *kit.Finder, s *collect.State) {
	temp := false
	for _, p := range s.Profiles {
		if p.Temp {
			temp = true
		}
	}
	for _, c := range s.ProfileEv {
		if c.ID == 1511 || c.ID == 1515 {
			temp = true
		}
	}
	if temp {
		f.Add("loquet.profile.temp", report.SevProblem, "loquet.f.temp")
	}
	for _, p := range s.Profiles {
		if p.Bak {
			x := f.Add("loquet.profile.bak", report.SevProblem, "loquet.f.bak", p.Path)
			x.Subject = p.SID
		}
	}
}
