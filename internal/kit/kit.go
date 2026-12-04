// Package kit regroupe les aides communes des outils Casse ajoutés en
// décembre 2026 (constats localisés, tailles de dossiers bornées).
// TODO socle : à remonter dans socle/report si d'autres outils l'adoptent.
package kit

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/maxb1906/socle/v2/i18n"
	"github.com/maxb1906/socle/v2/report"
)

// Finder fabrique des constats localisés : titre = clé, détail = clé.detail,
// remédiation = clé.fix (s'ils existent dans le catalogue).
type Finder struct {
	L      i18n.Localizer
	Source string
	Out    []report.Finding
}

// Add ajoute un constat et le renvoie pour compléter Subject/Evidence.
func (f *Finder) Add(code string, sev report.Severity, key string, args ...any) *report.Finding {
	x := report.Finding{Code: code, Severity: sev, Title: f.L.T(key, args...), Source: f.Source}
	if s := f.L.T(key + ".detail"); s != key+".detail" {
		x.Detail = s
	}
	if s := f.L.T(key + ".fix"); s != key+".fix" {
		x.Remediation = s
	}
	f.Out = append(f.Out, x)
	return &f.Out[len(f.Out)-1]
}

// DirSize calcule la taille d'un dossier en s'arrêtant après max fichiers ou
// le délai donné ; complete est faux si le parcours a été interrompu.
func DirSize(root string, max int, timeout time.Duration) (size int64, files int, complete bool) {
	if _, err := os.Stat(root); err != nil {
		return 0, 0, true
	}
	deadline := time.Now().Add(timeout)
	complete = true
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // dossier illisible : ignoré, le parcours continue
		}
		if files >= max || time.Now().After(deadline) {
			complete = false
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				size += info.Size()
				files++
			}
		}
		return nil
	})
	return size, files, complete
}

// Human rend une taille en Mo/Go.
func Human(n int64) string {
	const mb = 1 << 20
	if n >= 1<<30 {
		return formatFloat(float64(n)/(1<<30)) + " Go"
	}
	return formatFloat(float64(n)/mb) + " Mo"
}

func formatFloat(f float64) string {
	s := []byte{}
	i := int64(f*10 + 0.5)
	s = append(s, []byte(itoa(i/10))...)
	if i%10 != 0 {
		s = append(s, ',')
		s = append(s, byte('0'+i%10))
	}
	return string(s)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
