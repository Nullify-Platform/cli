package daemon

import "fmt"

// approvalMaxBytes is the largest change or tool input that an approval
// request carries. A larger one is left out, and the request says so.
const approvalMaxBytes = 1 << 20

// approvalTooLarge says that an approval request leaves out what, which is
// n bytes.
func approvalTooLarge(what string, n int) string {
	return fmt.Sprintf("%s is %d bytes, over the %d byte limit of an approval, so this request leaves it out. Answer at the terminal of the session to see it.", what, n, approvalMaxBytes)
}

// withNote adds note to question on a new line.
func withNote(question, note string) string {
	if note == "" {
		return question
	}
	if question == "" {
		return note
	}
	return question + "\n" + note
}
