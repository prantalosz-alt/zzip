package main

// The language picker's own text (settings_windows.go). It lives in its own shard so
// the six conversion shards stay as their authors left them.
func init() {
	register(langEN, map[string]string{
		"Γλώσσα":           "Language",
		"Γλώσσα του Zzip:": "Zzip's language:",
		"    Μερικές ετικέτες αλλάζουν μετά την επανεκκίνηση του Zzip.":              "    Some labels change after you restart Zzip.",
		"Η γλώσσα άλλαξε. Μερικές ετικέτες αλλάζουν μετά την επανεκκίνηση του Zzip.": "The language has changed. Some labels change after you restart Zzip.",
	})
}
