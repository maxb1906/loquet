package collect

import (
	"bufio"
	"regexp"
	"strconv"
	"strings"
)

// KV lit les lignes « Clé : Valeur » (dsregcmd /status, w32tm /query).
func KV(out string) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		i := strings.Index(l, ":")
		if i <= 0 || strings.HasPrefix(l, "+") || strings.HasPrefix(l, "|") {
			continue
		}
		k := strings.TrimSpace(l[:i])
		if _, dup := m[k]; !dup { // première occurrence (dsregcmd répète certaines clés par section)
			m[k] = strings.TrimSpace(l[i+1:])
		}
	}
	return m
}

// Join est l'état d'appartenance (dsregcmd /status).
type Join struct {
	AzureAD     bool   `json:"azure_ad"`
	Domain      bool   `json:"domain"`
	Workplace   bool   `json:"workplace"`
	DomainName  string `json:"domain_name,omitempty"`
	TenantName  string `json:"tenant,omitempty"`
	PRT         *bool  `json:"prt,omitempty"`
	NgcSet      *bool  `json:"ngc_set,omitempty"`
	TPM         *bool  `json:"tpm_protected,omitempty"`
	DeviceAuth  string `json:"device_auth,omitempty"`
	Diagnostics string `json:"diagnostics,omitempty"` // erreur dsregcmd éventuelle
}

func yes(m map[string]string, k string) *bool {
	v, ok := m[k]
	if !ok {
		return nil
	}
	b := strings.EqualFold(v, "YES")
	return &b
}

// ParseDsreg interprète dsregcmd /status (clés anglaises, non traduites).
func ParseDsreg(out string) Join {
	m := KV(out)
	b := func(k string) bool { p := yes(m, k); return p != nil && *p }
	j := Join{AzureAD: b("AzureAdJoined"), Domain: b("DomainJoined"), Workplace: b("WorkplaceJoined"),
		DomainName: m["DomainName"], TenantName: m["TenantName"], PRT: yes(m, "AzureAdPrt"), NgcSet: yes(m, "NgcSet"),
		TPM: yes(m, "TpmProtected"), DeviceAuth: m["DeviceAuthStatus"]}
	for _, k := range []string{"Attempt Status", "AD Connectivity Test", "Client ErrorCode", "Server ErrorCode"} {
		if v := m[k]; v != "" && !strings.EqualFold(v, "PASS") && v != "0x0" {
			j.Diagnostics = strings.TrimSpace(j.Diagnostics + " " + k + "=" + v)
		}
	}
	return j
}

// Channel est l'état du canal sécurisé (nltest /sc_query).
type Channel struct {
	OK     bool   `json:"ok"`
	DC     string `json:"dc,omitempty"`
	Status string `json:"status,omitempty"`
}

var (
	ntDC     = regexp.MustCompile(`\\\\([A-Za-z0-9.\-_]+)`)
	ntStatus = regexp.MustCompile(`(?i)Status\s*=\s*(\d+)\s+(0x[0-9a-f]+)\s*(\S*)`)
)

// ParseNltest interprète nltest /sc_query:<domaine>. Le premier « Status = »
// est celui de la connexion de l'approbation (le texte est localisé, pas les
// codes).
func ParseNltest(out string) Channel {
	var c Channel
	ms := ntStatus.FindAllStringSubmatch(out, -1)
	if len(ms) > 0 {
		c.Status = ms[0][2]
		if ms[0][3] != "" {
			c.Status += " " + ms[0][3]
		}
		c.OK = ms[0][1] == "0"
	}
	if m := ntDC.FindStringSubmatch(out); m != nil {
		c.DC = m[1]
	}
	if c.DC == "" {
		c.OK = false
	}
	return c
}

var stripLine = regexp.MustCompile(`\d{1,2}:\d{2}:\d{2}[^,]*,\s*([+-]\d+[.,]\d+)s`)

// ParseStripchart renvoie le décalage (secondes, valeur absolue la plus
// grande des échantillons) de w32tm /stripchart /dataonly, et false si aucun
// échantillon n'est lisible (serveur injoignable : « error: 0x800705B4 »).
func ParseStripchart(out string) (float64, bool) {
	var worst float64
	ok := false
	for _, m := range stripLine.FindAllStringSubmatch(out, -1) {
		f, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64)
		if err != nil {
			continue
		}
		if f < 0 {
			f = -f
		}
		if !ok || f > worst {
			worst = f
		}
		ok = true
	}
	return worst, ok
}

var ticketCount = regexp.MustCompile(`\(\s*(\d+)\s*\)`)

// ParseKlist renvoie le nombre de tickets en cache (-1 si illisible).
func ParseKlist(out string) int {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(l), "ticket") {
			if m := ticketCount.FindStringSubmatch(l); m != nil {
				n, _ := strconv.Atoi(m[1])
				return n
			}
		}
	}
	return -1
}

var credTarget = regexp.MustCompile(`(?im)^\s*[^:\r\n]*:\s*((?:Domain|LegacyGeneric|WindowsLive|Generic):target=\S+|(?:Domain|LegacyGeneric|Generic):\S+)\s*$`)

// Cred est un identifiant enregistré (nom de cible seulement, jamais le secret).
type Cred struct {
	Target string `json:"target"`
	Domain bool   `json:"domain"` // identifiant de type « Domain » (Windows)
}

// ParseCmdkey interprète cmdkey /list (lignes « Cible : … » / « Target: … »).
func ParseCmdkey(out string) []Cred {
	var cs []Cred
	for _, m := range credTarget.FindAllStringSubmatch(out, -1) {
		t := m[1]
		if i := strings.Index(t, "target="); i >= 0 {
			cs = append(cs, Cred{Target: t[i+len("target="):], Domain: strings.HasPrefix(t, "Domain:")})
		}
	}
	return cs
}
