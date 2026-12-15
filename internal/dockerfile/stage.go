package dockerfile

import (
	"fmt"
	"strings"
)

// Stage is one FROM block of a multi-stage build.
type Stage struct {
	Index        int
	Name         string // "AS name", lower-cased; empty when unnamed
	Image        string // the image as written, e.g. "golang:${GO}-alpine"
	Resolved     string // Image after ARG expansion
	Unresolved   []string
	Platform     string
	Parent       int // index of the stage this one builds on; -1 for an image
	From         *Instruction
	Instructions []*Instruction // the instructions after FROM
	Vars         map[string]string
}

// IsScratch reports whether the stage starts from the empty image.
func (s *Stage) IsScratch() bool { return strings.EqualFold(s.Resolved, "scratch") }

// Has reports whether the stage contains an instruction with the keyword.
func (s *Stage) Has(cmd string) bool { return s.Last(cmd) != nil }

// Last returns the last instruction with the keyword, or nil.
func (s *Stage) Last(cmd string) *Instruction {
	for i := len(s.Instructions) - 1; i >= 0; i-- {
		if s.Instructions[i].Cmd == cmd {
			return s.Instructions[i]
		}
	}
	return nil
}

func (f *File) buildStages() error {
	global := map[string]string{}
	var cur *Stage
	for _, in := range f.Instructions {
		if in.Cmd == "FROM" {
			st, err := f.newStage(in, global)
			if err != nil {
				return err
			}
			cur = st
			f.Stages = append(f.Stages, st)
			in.Stage = st.Index
			continue
		}
		if cur == nil {
			in.Stage = -1
			if in.Cmd != "ARG" {
				return fmt.Errorf("line %d: %s before the first FROM (only ARG may come first)", in.StartLine, in.Cmd)
			}
			for _, kv := range KeyValues(in.Rest, false) {
				if kv.HasValue {
					global[kv.Key] = Expand(kv.Value, global)
				} else if _, ok := global[kv.Key]; !ok {
					global[kv.Key] = ""
				}
			}
			f.Global = append(f.Global, in)
			continue
		}
		in.Stage = cur.Index
		cur.Instructions = append(cur.Instructions, in)
		switch in.Cmd {
		case "ARG":
			for _, kv := range KeyValues(in.Rest, false) {
				switch {
				case kv.HasValue:
					cur.Vars[kv.Key] = Expand(kv.Value, cur.Vars)
				default:
					// A bare ARG re-imports the global default.
					if v, ok := global[kv.Key]; ok {
						cur.Vars[kv.Key] = v
					} else if _, ok := cur.Vars[kv.Key]; !ok {
						cur.Vars[kv.Key] = ""
					}
				}
			}
		case "ENV":
			for _, kv := range KeyValues(in.Rest, true) {
				cur.Vars[kv.Key] = Expand(kv.Value, cur.Vars)
			}
		}
	}
	if len(f.Stages) == 0 && len(f.Instructions) > 0 {
		return fmt.Errorf("no FROM instruction")
	}
	return nil
}

func (f *File) newStage(in *Instruction, global map[string]string) (*Stage, error) {
	words := strings.Fields(in.Rest)
	if len(words) == 0 {
		return nil, fmt.Errorf("line %d: FROM needs an image", in.StartLine)
	}
	st := &Stage{
		Index:  len(f.Stages),
		Image:  words[0],
		Parent: -1,
		From:   in,
		Vars:   map[string]string{},
	}
	if len(words) >= 3 && strings.EqualFold(words[1], "AS") {
		st.Name = strings.ToLower(words[2])
	}
	st.Platform, _ = in.Flag("platform")
	st.Resolved, st.Unresolved = ExpandStrict(st.Image, global)
	for _, prev := range f.Stages {
		if prev.Name != "" && strings.EqualFold(prev.Name, st.Resolved) {
			st.Parent = prev.Index
			// Variables carry over from the parent stage.
			for k, v := range prev.Vars {
				st.Vars[k] = v
			}
		}
	}
	return st, nil
}

// StageByRef finds a stage by name or numeric index, as used by
// "COPY --from=". It returns nil when ref names an external image.
func (f *File) StageByRef(ref string) *Stage {
	for _, s := range f.Stages {
		if s.Name != "" && strings.EqualFold(s.Name, ref) {
			return s
		}
		if fmt.Sprint(s.Index) == ref {
			return s
		}
	}
	return nil
}
