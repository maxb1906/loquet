package collect

import (
	"context"
	"testing"
	"time"

	"github.com/maxb1906/socle/v2/winutil"
)

const dsreg = `
+----------------------------------------------------------------------+
| Device State                                                         |
+----------------------------------------------------------------------+

             AzureAdJoined : YES
          EnterpriseJoined : NO
              DomainJoined : YES
                DomainName : CONTOSO
               Device Name : PC01.contoso.local

+----------------------------------------------------------------------+
| Device Details                                                       |
+----------------------------------------------------------------------+
              TpmProtected : NO
          DeviceAuthStatus : SUCCESS

+----------------------------------------------------------------------+
| Tenant Details                                                       |
+----------------------------------------------------------------------+
                TenantName : Contoso
+----------------------------------------------------------------------+
| User State                                                           |
+----------------------------------------------------------------------+
                    NgcSet : NO
           WorkplaceJoined : NO
+----------------------------------------------------------------------+
| SSO State                                                            |
+----------------------------------------------------------------------+
                AzureAdPrt : NO
+----------------------------------------------------------------------+
| Diagnostic Data                                                      |
+----------------------------------------------------------------------+
            Attempt Status : 0xc000006d
`

func TestParseDsreg(t *testing.T) {
	j := ParseDsreg(dsreg)
	if !j.AzureAD || !j.Domain || j.Workplace || j.DomainName != "CONTOSO" || j.TenantName != "Contoso" || j.PRT == nil || *j.PRT || j.TPM == nil || *j.TPM || j.DeviceAuth != "SUCCESS" || j.Diagnostics != "Attempt Status=0xc000006d" {
		t.Fatalf("%+v", j)
	}
}

func TestParseNltest(t *testing.T) {
	ok := "Flags: 30 HAS_IP  HAS_TIMESERV\nTrusted DC Name \\\\DC1.contoso.local\nTrusted DC Connection Status Status = 0 0x0 NERR_Success\nThe command completed successfully\n"
	fr := "Indicateurs : 0\nNom du DC approuvé \nÉtat de connexion du DC approuvé Status = 1311 0x51f ERROR_NO_LOGON_SERVERS\nLa commande s'est correctement déroulée\n"
	broken := "Flags: 0\nTrusted DC Name \\\\DC2.contoso.local\nTrusted DC Connection Status Status = 5 0x5 ERROR_ACCESS_DENIED\n"
	if c := ParseNltest(ok); !c.OK || c.DC != "DC1.contoso.local" || c.Status != "0x0 NERR_Success" {
		t.Errorf("%+v", c)
	}
	if c := ParseNltest(fr); c.OK || c.DC != "" || c.Status != "0x51f ERROR_NO_LOGON_SERVERS" {
		t.Errorf("%+v", c)
	}
	if c := ParseNltest(broken); c.OK || c.DC != "DC2.contoso.local" {
		t.Errorf("%+v", c)
	}
}

func TestParseStripchart(t *testing.T) {
	en := "Tracking DC1 [10.0.0.1:123].\nCollecting 3 samples.\n10:00:00, +00.0123456s\n10:00:02, -312.5000000s\n10:00:04, +00.0200000s\n"
	fr := "Suivi de DC1 [10.0.0.1:123].\n10:00:00, +01,5000000s\n"
	if f, ok := ParseStripchart(en); !ok || f != 312.5 {
		t.Error(f, ok)
	}
	if f, ok := ParseStripchart(fr); !ok || f != 1.5 {
		t.Error(f, ok)
	}
	if _, ok := ParseStripchart("10:00:00, error: 0x800705B4\n"); ok {
		t.Error("erreur prise pour un échantillon")
	}
}

func TestParseKlistCmdkey(t *testing.T) {
	if n := ParseKlist("\nCurrent LogonId is 0:0x3e7\n\nCached Tickets: (4)\n"); n != 4 {
		t.Error(n)
	}
	if n := ParseKlist("\nID d'ouverture de session actuelle : 0:0x3e7\n\nTickets mis en cache : (0)\n"); n != 0 {
		t.Error(n)
	}
	out := "\nInformations d'identification actuellement stockées :\n\n    Cible : Domain:target=FILESRV\n    Type : Mot de passe du domaine\n    Utilisateur : CONTOSO\\jdoe\n\n    Target: LegacyGeneric:target=MicrosoftAccount:user=x@y\n    Type: Generic\n"
	cs := ParseCmdkey(out)
	if len(cs) != 2 || cs[0].Target != "FILESRV" || !cs[0].Domain || cs[1].Domain {
		t.Fatalf("%+v", cs)
	}
}

func TestCollect(t *testing.T) {
	reg := winutil.NewMemRegistry()
	_ = reg.Set(winutil.HKLM, profileList+`\S-1-5-21-1-2-3-1001`, winutil.SZ("ProfileImagePath", `C:\Users\TEMP`))
	_ = reg.Set(winutil.HKLM, profileList+`\S-1-5-21-1-2-3-1002.bak`, winutil.SZ("ProfileImagePath", `C:\Users\jdoe`))
	_ = reg.Set(winutil.HKLM, profileList+`\S-1-5-18`, winutil.SZ("ProfileImagePath", `C:\Windows\system32\config\systemprofile`))
	now := time.Now()
	ev := &winutil.FakeEvents{Events: []winutil.Event{
		{Channel: "System", Provider: "NETLOGON", ID: 5719, Time: now.Add(-time.Hour)},
		{Channel: "Security", ID: 4740, Time: now.Add(-time.Hour), Data: map[string]string{"TargetUserName": "jdoe", "TargetDomainName": "PC07"}},
		{Channel: "Security", ID: 4625, Time: now.Add(-2 * time.Hour), Data: map[string]string{"TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "WorkstationName": "PC07", "SubStatus": "0xC000006A"}},
		{Channel: "Security", ID: 4625, Time: now.Add(-3 * time.Hour), Data: map[string]string{"TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "WorkstationName": "PC07", "SubStatus": "0xC000006A"}},
	}}
	run := &winutil.FakeRunner{Outputs: map[string]winutil.CmdOutput{
		"dsregcmd.exe /status":                                     {Stdout: []byte(dsreg)},
		"nltest.exe /sc_query:CONTOSO":                             {Stdout: []byte("Trusted DC Name \\\\DC1\nTrusted DC Connection Status Status = 0 0x0 NERR_Success\n")},
		"w32tm.exe /stripchart /computer:DC1 /samples:3 /dataonly": {Stdout: []byte("10:00:00, +90.0s\n")},
		"klist.exe": {Stdout: []byte("Cached Tickets: (2)\n")},
	}}
	s := Collect(context.Background(), Env{Reg: reg, Events: ev, Run: run, Admin: true, Days: 7})
	if s.Channel == nil || !s.Channel.OK || s.Skew == nil || *s.Skew != 90 || s.Tickets != 2 || !s.SecLogRead {
		t.Fatalf("%+v", s)
	}
	if len(s.Lockouts) != 1 || s.Lockouts[0].Source != "PC07" || len(s.Failures) != 1 || s.Failures[0].Count != 2 || s.Failures[0].User != `CONTOSO\jdoe` || s.Failures[0].Status != "0xc000006a" {
		t.Fatalf("%+v %+v", s.Lockouts, s.Failures)
	}
	if len(s.Profiles) != 2 || !s.Profiles[0].Temp || !s.Profiles[1].Bak || len(s.Netlogon) != 1 {
		t.Fatalf("%+v", s.Profiles)
	}
}
