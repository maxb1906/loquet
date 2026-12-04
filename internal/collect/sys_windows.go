//go:build windows

package collect

import (
	"os"

	"github.com/maxb1906/socle/v2/winutil"
)

// SystemEnv renvoie l'environnement du poste Windows.
func SystemEnv() Env {
	return Env{Reg: winutil.SystemRegistry(), Events: winutil.SystemEvents(), Run: winutil.ExecRunner{},
		Admin: winutil.IsAdmin(), Days: 7, Domain: os.Getenv("USERDNSDOMAIN")}
}
