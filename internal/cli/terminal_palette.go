package cli

// Color conveys the result of a check or an available action. A rule's
// configured severity and the names of inputs are context, never verdicts.
// Keep the words meaningful when color is disabled or the palette is remapped.
const (
	toneFailure = "31;1"
	toneWarning = "33;1"
	toneGood    = "32;1"
	toneAction  = "36;1"
	toneNeutral = "1"
)
