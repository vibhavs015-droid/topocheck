package render

import (
	"bytes"
	"encoding/json"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
)

type WorktreeMeta struct {
	Cur    string `json:"cur"`
	Br     string `json:"br"`
	Linked bool   `json:"linked"`
	Main   string `json:"main"`
}

type EnvMeta struct {
	Engine string `json:"engine,omitempty"`
	OS     string `json:"os"`
	Cov    string `json:"cov"`
}

type Report struct {
	V   int                 `json:"v"`
	OK  bool                `json:"ok"`
	MS  int64               `json:"ms"`
	WT  *WorktreeMeta       `json:"wt,omitempty"`
	Env *EnvMeta            `json:"env,omitempty"`
	F   []correlate.Finding `json:"f,omitempty"`
}

func cloneReport(rep Report) Report {
	if rep.WT != nil {
		wt := *rep.WT
		rep.WT = &wt
	}
	if rep.Env != nil {
		env := *rep.Env
		rep.Env = &env
	}
	if rep.F != nil {
		findings := make([]correlate.Finding, len(rep.F))
		copy(findings, rep.F)
		for i := range findings {
			if rep.F[i].Keys != nil {
				keys := make([]string, len(rep.F[i].Keys))
				copy(keys, rep.F[i].Keys)
				findings[i].Keys = keys
			}
		}
		rep.F = findings
	}
	return rep
}

// EncodeJSON sanitizes the report and encodes it as compact single-line JSON
// terminated by a newline. A secret canary in the final bytes aborts encoding
// with ErrTripwireTriggered without emitting any output.
func EncodeJSON(rep Report) ([]byte, error) {
	rep = cloneReport(rep)
	SanitizeReport(&rep)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	if err := CheckTripwire(data); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}
