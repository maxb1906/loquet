// Package collect relève l'état d'authentification et de session du poste :
// appartenance (domaine, Entra), canal sécurisé, horloge, Kerberos,
// verrouillages, profils, Windows Hello et identifiants enregistrés (noms
// seulement). Lecture seule.
package collect

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/socle/v2/winutil"
)

// Env regroupe les accès au poste.
type Env struct {
	Reg    winutil.Registry
	Events winutil.EventSource
	Run    winutil.Runner
	Admin  bool
	Days   int
	// Domain est le domaine NetBIOS/DNS de repli (USERDNSDOMAIN) si dsregcmd ne le donne pas.
	Domain string
}

// Profile est une entrée de ProfileList.
type Profile struct {
	SID   string `json:"sid"`
	Path  string `json:"path"`
	State int64  `json:"state"`
	Bak   bool   `json:"bak,omitempty"`
	Temp  bool   `json:"temp,omitempty"`
}

// Lockout est un verrouillage de compte (4740) ou un échec groupé (4625).
type Lockout struct {
	User   string    `json:"user"`
	Source string    `json:"source,omitempty"` // poste appelant (4740) ou station/IP (4625)
	Count  int       `json:"count"`
	Last   time.Time `json:"last"`
	Status string    `json:"status,omitempty"` // 4625 : sous-statut (0xC000006A mauvais mot de passe…)
}

// Counted compte des événements d'un type.
type Counted struct {
	ID    int       `json:"id"`
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// State est le relevé complet.
type State struct {
	Join       Join              `json:"join"`
	Channel    *Channel          `json:"secure_channel,omitempty"`
	TimeSource string            `json:"time_source,omitempty"`
	Skew       *float64          `json:"skew_seconds,omitempty"`
	Tickets    int               `json:"tickets"`
	Netlogon   []Counted         `json:"netlogon,omitempty"`
	Lockouts   []Lockout         `json:"lockouts,omitempty"`
	Failures   []Lockout         `json:"failures,omitempty"`
	Profiles   []Profile         `json:"profiles,omitempty"`
	ProfileEv  []Counted         `json:"profile_events,omitempty"`
	HelloErrs  int               `json:"hello_errors"`
	BioSvc     int               `json:"wbiosrvc_start"`
	Creds      []Cred            `json:"credentials,omitempty"`
	SecLogRead bool              `json:"security_log_read"`
	Errors     map[string]string `json:"errors,omitempty"`
}

const timeout = 30 * time.Second

func (e Env) out(ctx context.Context, name string, args ...string) (string, error) {
	o, err := e.Run.Run(ctx, timeout, name, args...)
	if err != nil {
		return "", err
	}
	return string(o.Stdout), nil
}

func countEvents(evs []winutil.Event) []Counted {
	m := map[int]*Counted{}
	for _, e := range evs {
		c := m[e.ID]
		if c == nil {
			c = &Counted{ID: e.ID}
			m[e.ID] = c
		}
		c.Count++
		if e.Time.After(c.Last) {
			c.Last = e.Time
		}
	}
	var out []Counted
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lockouts regroupe 4740 (verrouillages) et 4625 (échecs) par compte et origine.
func Lockouts(evs []winutil.Event) (locks, fails []Lockout) {
	type key struct {
		id        int
		user, src string
	}
	m := map[key]*Lockout{}
	var order []key
	for _, e := range evs {
		user := e.Data["TargetUserName"]
		if d := e.Data["TargetDomainName"]; e.ID == 4625 && d != "" && d != "-" {
			user = d + `\` + user
		}
		src := e.Data["TargetDomainName"] // 4740 : poste appelant
		if e.ID == 4625 {
			src = firstNonEmpty(e.Data["WorkstationName"], e.Data["IpAddress"])
		}
		k := key{e.ID, user, src}
		l := m[k]
		if l == nil {
			l = &Lockout{User: user, Source: src}
			if e.ID == 4625 {
				l.Status = strings.ToLower(firstNonEmpty(e.Data["SubStatus"], e.Data["Status"]))
			}
			m[k] = l
			order = append(order, k)
		}
		l.Count++
		if e.Time.After(l.Last) {
			l.Last = e.Time
		}
	}
	for _, k := range order {
		if k.id == 4740 {
			locks = append(locks, *m[k])
		} else {
			fails = append(fails, *m[k])
		}
	}
	sort.SliceStable(fails, func(i, j int) bool { return fails[i].Count > fails[j].Count })
	return locks, fails
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x = strings.TrimSpace(x); x != "" && x != "-" {
			return x
		}
	}
	return ""
}

const profileList = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// Profiles lit ProfileList (comptes S-1-5-21 seulement).
func Profiles(r winutil.Registry) []Profile {
	keys, _ := r.Subkeys(winutil.HKLM, profileList)
	var out []Profile
	for _, k := range keys {
		if !strings.HasPrefix(k, "S-1-5-21-") {
			continue
		}
		p := Profile{SID: strings.TrimSuffix(k, ".bak"), Bak: strings.HasSuffix(k, ".bak")}
		p.Path, _ = winutil.GetString(r, winutil.HKLM, profileList+`\`+k, "ProfileImagePath")
		st, _ := winutil.GetInt(r, winutil.HKLM, profileList+`\`+k, "State")
		p.State = int64(st)
		base := strings.ToUpper(p.Path[strings.LastIndex(p.Path, `\`)+1:])
		p.Temp = base == "TEMP" || strings.HasPrefix(base, "TEMP.")
		out = append(out, p)
	}
	return out
}

// Collect fait le relevé complet.
func Collect(ctx context.Context, env Env) *State {
	s := &State{Tickets: -1, BioSvc: -1, Errors: map[string]string{}}
	if o, err := env.out(ctx, "dsregcmd.exe", "/status"); err != nil {
		s.Errors["dsregcmd"] = err.Error()
	} else {
		s.Join = ParseDsreg(o)
	}
	dom := s.Join.DomainName
	if dom == "" {
		dom = env.Domain
	}
	if s.Join.Domain && dom != "" {
		if o, err := env.out(ctx, "nltest.exe", "/sc_query:"+dom); err != nil && o == "" {
			s.Errors["nltest"] = err.Error()
		} else {
			c := ParseNltest(o)
			s.Channel = &c
		}
		if s.Channel != nil && s.Channel.DC != "" {
			if o, err := env.out(ctx, "w32tm.exe", "/stripchart", "/computer:"+s.Channel.DC, "/samples:3", "/dataonly"); err == nil {
				if f, ok := ParseStripchart(o); ok {
					s.Skew = &f
				}
			}
		}
	}
	if o, err := env.out(ctx, "w32tm.exe", "/query", "/source"); err == nil {
		s.TimeSource = strings.TrimSpace(o)
	}
	if o, err := env.out(ctx, "klist.exe"); err == nil {
		s.Tickets = ParseKlist(o)
	}
	if o, err := env.out(ctx, "cmdkey.exe", "/list"); err == nil {
		s.Creds = ParseCmdkey(o)
	}
	since := time.Now().AddDate(0, 0, -max(env.Days, 1))
	if env.Events != nil {
		if evs, err := env.Events.Query(winutil.EventQuery{Channel: "System", Providers: []string{"NETLOGON"}, IDs: []int{3210, 5719, 5722, 5723, 5805}, Since: since}); err == nil {
			s.Netlogon = countEvents(evs)
		} else {
			s.Errors["netlogon"] = err.Error()
		}
		if evs, err := env.Events.Query(winutil.EventQuery{Channel: "Application", Providers: []string{"Microsoft-Windows-User Profiles Service"}, IDs: []int{1511, 1515, 1508, 1521}, Since: since}); err == nil {
			s.ProfileEv = countEvents(evs)
		}
		if evs, err := env.Events.Query(winutil.EventQuery{Channel: "Microsoft-Windows-HelloForBusiness/Operational", Since: since}); err == nil {
			for _, e := range evs {
				if e.Level == 2 || e.Level == 1 {
					s.HelloErrs++
				}
			}
		}
		if env.Admin {
			evs, err := env.Events.Query(winutil.EventQuery{Channel: "Security", IDs: []int{4740, 4625}, Since: since, Max: 2000})
			if err != nil {
				s.Errors["security"] = err.Error()
			} else {
				s.SecLogRead = true
				s.Lockouts, s.Failures = Lockouts(evs)
			}
		}
	}
	s.Profiles = Profiles(env.Reg)
	if n, ok := winutil.GetInt(env.Reg, winutil.HKLM, `SYSTEM\CurrentControlSet\Services\WbioSrvc`, "Start"); ok {
		s.BioSvc = int(n)
	}
	if len(s.Errors) == 0 {
		s.Errors = nil
	}
	return s
}
