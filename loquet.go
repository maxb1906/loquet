// Package loquet est l'outil de diagnostic d'authentification et de session
// de la suite Casse (cadrage docs/cadrages/loquet.md). Lecture seule.
package loquet

import (
	"embed"
	"encoding/json"
	"flag"
	"io/fs"
	"strconv"
	"strings"

	"github.com/maxb1906/loquet/internal/analyze"
	"github.com/maxb1906/loquet/internal/collect"
	_ "github.com/maxb1906/loquet/internal/loc" // catalogues
	"github.com/maxb1906/socle/v2/app"
	"github.com/maxb1906/socle/v2/report"
	"github.com/maxb1906/socle/v2/suite"
)

//go:embed frontend
var frontend embed.FS

// Env est remplaçable dans les tests.
var Env = collect.SystemEnv

// Tool renvoie la définition de Loquet.
func Tool() *app.Tool {
	fe, _ := fs.Sub(frontend, "frontend")
	return &app.Tool{ID: "loquet", Suite: "casse", TitleKey: "loquet.title", Assets: fe, Width: 1180, Height: 800,
		Commands: []app.Command{{Name: "check", Summary: "loquet.cmd.check", Usage: "[--days N]", Run: cmdCheck}},
		Methods: map[string]app.Method{
			"check": func(c *app.Context, a json.RawMessage) (any, error) {
				var x struct {
					Days int `json:"days"`
				}
				if err := app.Decode(a, &x); err != nil {
					return nil, err
				}
				r := Check(c, x.Days)
				c.FinishReport(r)
				return r, nil
			},
		},
		Contract: &app.Contract{Domain: "session", Scope: suite.ScopeMachine, Profiles: []app.Profile{
			{Profile: suite.Profile{ID: "bilan", Label: suite.T3("Authentification et session", "Aanmelding en sessie", "Sign-in and session"),
				Admin: suite.AdminRecommended, DurationS: 30, Params: map[string]any{"jours": 7},
				Footprint: suite.T3("Lecture seule : dsregcmd /status, nltest /sc_query, w32tm (mesure), klist, cmdkey /list (noms), journaux Système/Application/Sécurité, ProfileList.",
					"Alleen lezen: dsregcmd /status, nltest /sc_query, w32tm (meting), klist, cmdkey /list (namen), logboeken Systeem/Toepassing/Beveiliging, ProfileList.",
					"Read-only: dsregcmd /status, nltest /sc_query, w32tm (measurement), klist, cmdkey /list (names), System/Application/Security logs, ProfileList.")},
				Run: func(c *app.Context, req *suite.Request) (*report.Report, error) {
					d, _ := strconv.Atoi(req.Param("jours", "7"))
					return Check(c, d), nil
				}},
		}},
	}
}

func cmdCheck(c *app.Context, args []string) (*report.Report, error) {
	fl := flag.NewFlagSet("check", flag.ContinueOnError)
	days := fl.Int("days", 7, "")
	rest, err := app.ParseFlags(fl, args)
	if err != nil || len(rest) > 0 || *days < 1 {
		return nil, app.Usagef("check [--days N]")
	}
	return Check(c, *days), nil
}

// Check produit le rapport.
func Check(c *app.Context, days int) *report.Report {
	env := Env()
	if days > 0 {
		env.Days = days
	}
	s := collect.Collect(c, env)
	r := c.NewReport("loquet.report.check")
	for _, f := range analyze.Analyze(c.L, s) {
		r.Add(f)
	}
	sections(c, r, s)
	for k, e := range s.Errors {
		r.AddLimit(c.T("loquet.limit.collect", k, e))
	}
	if !s.SecLogRead {
		r.AddLimit(c.T("loquet.limit.security"))
	}
	if s.Join.Domain {
		r.AddLimit(c.T("loquet.limit.dc"))
	}
	r.AddLimit(c.T("loquet.limit.creds"))
	_ = r.SetData(s)
	return r
}

func yn(c *app.Context, b *bool) string {
	switch {
	case b == nil:
		return ""
	case *b:
		return c.T("app.yes")
	}
	return c.T("app.no")
}

func sections(c *app.Context, r *report.Report, s *collect.State) {
	j := s.Join
	b := func(v bool) *bool { return &v }
	r.AddSection(report.Section{ID: "join", Title: c.T("loquet.s.join"), KV: [][2]string{
		{c.T("loquet.k.domain"), yn(c, b(j.Domain)) + " " + j.DomainName}, {c.T("loquet.k.entra"), yn(c, b(j.AzureAD))},
		{c.T("loquet.k.workplace"), yn(c, b(j.Workplace))}, {c.T("loquet.k.tenant"), j.TenantName},
		{c.T("loquet.k.prt"), yn(c, j.PRT)}, {c.T("loquet.k.ngc"), yn(c, j.NgcSet)}}})
	tm := report.Section{ID: "time", Title: c.T("loquet.s.time"), KV: [][2]string{{c.T("loquet.k.source"), s.TimeSource}}}
	if ch := s.Channel; ch != nil {
		tm.KV = append(tm.KV, [2]string{c.T("loquet.k.channel"), yn(c, b(ch.OK)) + " " + ch.Status}, [2]string{c.T("loquet.k.dc"), ch.DC})
	}
	if s.Skew != nil {
		tm.KV = append(tm.KV, [2]string{c.T("loquet.k.skew"), strconv.FormatFloat(*s.Skew, 'f', 2, 64)})
	}
	if s.Tickets >= 0 {
		tm.KV = append(tm.KV, [2]string{c.T("loquet.k.tickets"), strconv.Itoa(s.Tickets)})
	}
	r.AddSection(tm)
	if len(s.Lockouts)+len(s.Failures) > 0 {
		t := report.Table{Columns: []string{c.T("loquet.c.kind"), c.T("loquet.c.user"), c.T("loquet.c.source"), c.T("loquet.c.count"), c.T("loquet.c.last")}}
		add := func(kind string, ls []collect.Lockout) {
			for i, l := range ls {
				if i >= 20 {
					break
				}
				t.Rows = append(t.Rows, []string{kind, l.User, l.Source, strconv.Itoa(l.Count), l.Last.Local().Format("2006-01-02 15:04")})
			}
		}
		add(c.T("loquet.lock"), s.Lockouts)
		add(c.T("loquet.fail"), s.Failures)
		r.AddSection(report.Section{ID: "accounts", Title: c.T("loquet.s.accounts"), Tables: []report.Table{t}})
	}
	pt := report.Table{Columns: []string{"SID", c.T("loquet.c.path"), c.T("loquet.c.state")}}
	for _, p := range s.Profiles {
		st := "0x" + strconv.FormatInt(p.State, 16)
		if p.Bak {
			st += " .bak"
		}
		pt.Rows = append(pt.Rows, []string{p.SID, p.Path, st})
	}
	r.AddSection(report.Section{ID: "profiles", Title: c.T("loquet.s.profiles"), Tables: []report.Table{pt}})
	if len(s.Creds) > 0 {
		var ts []string
		for _, cr := range s.Creds {
			ts = append(ts, cr.Target)
		}
		r.AddSection(report.Section{ID: "creds", Title: c.T("loquet.s.creds"), Text: strings.Join(ts, "\n")})
	}
}
