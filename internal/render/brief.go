package render

import (
	"fmt"
	"os"
	"strings"
)

// RenderBrief renders a concise human-readable report. ANSI styling is only
// emitted when color is requested and NO_COLOR / TERM=dumb do not disable it.
func RenderBrief(rep Report, color bool) (string, error) {
	rep = cloneReport(rep)
	SanitizeReport(&rep)

	useColor := color && os.Getenv("NO_COLOR") == "" && !strings.EqualFold(os.Getenv("TERM"), "dumb")

	var b strings.Builder
	if len(rep.F) == 0 {
		if rep.OK {
			b.WriteString("topocheck: ok\n")
		} else {
			b.WriteString("topocheck: no findings\n")
		}
		b.WriteString("summary: 0 blocker(s), 0 warning(s), 0 info\n")
		out := b.String()
		outBytes := []byte(out)
		if err := CheckTripwire(outBytes); err != nil {
			clear(outBytes)
			return "", err
		}
		return out, nil
	}

	var bCount, wCount, iCount int
	for _, f := range rep.F {
		sev := f.S
		switch f.S {
		case "B":
			bCount++
			if useColor {
				sev = "\x1b[31m" + f.S + "\x1b[0m"
			}
		case "W":
			wCount++
			if useColor {
				sev = "\x1b[33m" + f.S + "\x1b[0m"
			}
		case "I":
			iCount++
			if useColor {
				sev = "\x1b[36m" + f.S + "\x1b[0m"
			}
		default:
			if useColor {
				sev = "\x1b[90m" + f.S + "\x1b[0m"
			}
		}
		b.WriteString(sev)
		if f.ID != "" {
			b.WriteByte(' ')
			b.WriteString(f.ID)
		}
		if f.Svc != "" {
			b.WriteByte(' ')
			b.WriteString(f.Svc)
		}
		if f.Loc != "" {
			b.WriteByte(' ')
			b.WriteString(f.Loc)
		}
		if f.Port != 0 {
			fmt.Fprintf(&b, " port=%d", f.Port)
		}
		if f.Owner != "" {
			b.WriteByte(' ')
			b.WriteString(f.Owner)
		}
		if len(f.Keys) > 0 {
			b.WriteString(" keys=")
			b.WriteString(strings.Join(f.Keys, ","))
		}
		if f.Msg != "" {
			b.WriteString(" - ")
			b.WriteString(f.Msg)
		}
		if f.Fix != "" {
			b.WriteString(" (fix: ")
			b.WriteString(f.Fix)
			b.WriteByte(')')
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "summary: %d blocker(s), %d warning(s), %d info\n", bCount, wCount, iCount)

	out := b.String()
	outBytes := []byte(out)
	if err := CheckTripwire(outBytes); err != nil {
		clear(outBytes)
		return "", err
	}
	return out, nil
}
