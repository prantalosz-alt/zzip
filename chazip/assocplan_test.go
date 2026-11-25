package main

import (
	"strings"
	"testing"
)

func TestAssocPlan(t *testing.T) {
	exe := `C:\Users\a\AppData\Local\Programs\Zzip\Zzip.exe`
	plan := assocPlan(exe)
	get := func(key, name string) (string, bool) {
		for _, v := range plan {
			if v.Key == key && v.Name == name {
				return v.Value, true
			}
		}
		return "", false
	}
	for _, w := range []struct{ key, name, value string }{
		{".zzip", "", "Zzip.Archive"},
		{"Zzip.Archive", "", "Κλειδωμένο αρχείο Zzip"},
		{"Zzip.Archive", "FriendlyTypeName", "Κλειδωμένο αρχείο Zzip"},
		{`Zzip.Archive\DefaultIcon`, "", `"` + exe + `",1`}, // the padlock file icon, not the app's
		{`Zzip.Archive\shell`, "", "open"},
		{`Zzip.Archive\shell\open\command`, "", `"` + exe + `" "%1"`},
	} {
		if got, ok := get(w.key, w.name); !ok || got != w.value {
			t.Errorf("%s [%s] = %q, want %q", w.key, w.name, got, w.value)
		}
	}
	if tip, ok := get("Zzip.Archive", "InfoTip"); !ok || !strings.Contains(tip, "Κλειδωμένο") {
		t.Error("InfoTip")
	}
	if plan[len(plan)-1].Key != ext {
		t.Error("the extension must point at the ProgID only after the ProgID is complete")
	}
	// everything written is removed by unregisterAssociation
	for _, v := range plan {
		if v.Key == ext {
			continue
		}
		found := false
		for _, k := range assocKeys {
			found = found || k == v.Key
		}
		if !found {
			t.Errorf("%s is not removed on uninstall", v.Key)
		}
	}
}
