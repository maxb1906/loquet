//go:build !windows

package collect

import "github.com/maxb1906/socle/v2/winutil"

// SystemEnv renvoie l'environnement du poste (hors Windows : vide).
func SystemEnv() Env { return Env{Reg: winutil.SystemRegistry(), Run: winutil.ExecRunner{}, Days: 7} }
