package controlplane

import (
	"fmt"
	"reflect"
	"strings"
)

// Hot-reload contract: Config fields default to requiring a restart
// (fail-closed) unless annotated with a `reload` struct tag:
//   - reload:"hot"      reloads without restart;
//   - reload:"presence" contents hot-reload, toggling nil/non-nil needs restart;
//   - reload:"agent"    agent.calls.composites hot-reloads, other agent fields need restart.

// RestartRequired lists the settings that differ between cur and next and
// cannot be applied without a restart.
func RestartRequired(cur, next Config) []string {
	t := reflect.TypeFor[Config]()
	vc := reflect.ValueOf(cur)
	vn := reflect.ValueOf(next)
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			name = f.Name
		}
		switch f.Tag.Get("reload") {
		case "hot":
			continue
		case "presence":
			if vc.Field(i).IsNil() != vn.Field(i).IsNil() {
				out = append(out, name)
			}
		case "agent":
			ac, an := cur.Agent, next.Agent
			ac.Calls.Composites, an.Calls.Composites = nil, nil
			if !reflect.DeepEqual(ac, an) {
				out = append(out, "agent (except calls.composites)")
			}
		default:
			if !reflect.DeepEqual(vc.Field(i).Interface(), vn.Field(i).Interface()) {
				out = append(out, name)
			}
		}
	}
	return out
}

// CheckReload refuses a reload that changes restart-only settings.
func CheckReload(cur, next Config) error {
	if changed := RestartRequired(cur, next); len(changed) > 0 {
		return fmt.Errorf("these settings changed and require a restart: %s", strings.Join(changed, ", "))
	}
	return nil
}
