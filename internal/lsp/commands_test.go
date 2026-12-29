//go:build !windows

package lsp

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	sqlTarget = `{"type":"sast","id":"01SQL"}`

	ticketRoute = "/sast/findings/01SQL/ticket"
	allowRoute  = "/sast/findings/01SQL/allowlist"
	diffRoute   = "/sast/findings/01SQL/autofix/cache/diff"

	readyFix = `{"pullRequestTitle":"Use a parameter","explanation":"The name is data now.","diffs":[{"origName":"src/app.py","newName":"src/app.py","mode":1,"hunks":[{"header":"","wholeRange":{"lines":[
{"mode":1,"number":4,"content":"    db.run(\"select \" + name)"},{"mode":0,"number":4,"content":"    db.run(\"select ?\", name)"}]}}]}]}`
	otherFix = `{"diffs":[{"origName":"src/app.py","newName":"src/app.py","mode":1,"hunks":[{"header":"","wholeRange":{"lines":[{"mode":1,"number":4,"content":"other"},{"mode":0,"number":4,"content":"new"}]}}]}]}`
	linkFix  = `{"diffs":[{"origName":"../../x","newName":"../../x","mode":1,"hunks":[]}]}`
)

func TestCommands(t *testing.T) {
	tests := []struct {
		name, command, arguments, client string
		answers                          map[string]string
		// replies are the answers of the editor, in order, to the requests of the server.
		replies []string
		// want is the status of the result, or the code of the error.
		want     any
		writes   []string
		messages []string
	}{
		{
			"ticket after the client asked", commandTicket, sqlTarget, dialogClient, map[string]string{"POST " + ticketRoute: `{"ticket":{}}`}, nil,
			"ok", []string{"POST " + ticketRoute + " {}"}, []string{`Nullify: created the ticket for "SQL injection".`},
		},
		{
			"ticket confirmed", commandTicket, sqlTarget, trustedClient, map[string]string{"POST " + ticketRoute: `{"ticket":{}}`}, []string{`"result":{"title":"Create ticket"}`},
			"ok", []string{"POST " + ticketRoute + " {}"}, []string{`Nullify: created the ticket for "SQL injection".`},
		},
		{"ticket declined", commandTicket, sqlTarget, trustedClient, nil, []string{`"result":null`}, "declined", []string{}, []string{}},
		{
			"editor cannot ask", commandTicket, sqlTarget, trustedClient, nil, []string{`"error":{"code":-32601,"message":"no"}`},
			"declined", []string{}, []string{"Your editor could not ask you to confirm, so Nullify changed nothing. Use the nullify command in a terminal."},
		},
		{
			"allowlist", commandAllowlist, `{"type":"sast","id":"01SQL","kind":"UserFalsePositive","reason":" test\ndata "}`, dialogClient, map[string]string{"POST " + allowRoute: `{}`}, nil,
			"ok", []string{`POST ` + allowRoute + ` {"allowlistReason":"test data","allowlistType":"UserFalsePositive"}`}, []string{`Nullify: allowlisted "SQL injection" as false positive.`},
		},
		{"allowlist without a reason", commandAllowlist, `{"type":"sast","id":"01SQL","kind":"UserFalsePositive","reason":" \n"}`, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"allowlist of an unknown kind", commandAllowlist, `{"type":"sast","id":"01SQL","kind":"Never","reason":"x"}`, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"unknown type", commandTicket, `{"type":"weather","id":"01SQL"}`, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"id that is a path", commandTicket, `{"type":"sast","id":"../01SQL"}`, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"id of the wrong type", commandTicket, `{"type":"sast","id":7}`, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"two arguments", commandTicket, sqlTarget + "," + sqlTarget, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"no arguments", commandTicket, "", dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"unknown command", "nullify.deleteAll", sqlTarget, dialogClient, nil, nil, float64(codeInvalidParams), []string{}, []string{}},
		{"no fix yet, client must ask", commandFix, sqlTarget, dialogClient, nil, nil, "needsStart", []string{}, []string{}},
		{"no fix yet, declined", commandFix, sqlTarget, trustedClient, nil, []string{`"result":null`}, "declined", []string{}, []string{}},
		{"fix for the client to apply", commandFix, sqlTarget, dialogClient, map[string]string{"GET " + diffRoute: readyFix}, nil, "ready", []string{}, []string{}},
		{
			"fix applied", commandFix, sqlTarget, trustedClient, map[string]string{"GET " + diffRoute: readyFix}, []string{`"result":{"title":"Apply fix"}`, `"result":{"applied":true}`},
			"applied", []string{}, []string{`Nullify applied the fix for "SQL injection". Review the change before you commit it.`},
		},
		{
			"fix for other text", commandFix, sqlTarget, dialogClient, map[string]string{"GET " + diffRoute: otherFix}, nil, "error", []string{},
			[]string{`Nullify has a fix for "SQL injection", but it does not match your copy of the file. Pull the latest changes and try again. https://app.nullify.ai/findings?id=01SQL`},
		},
		{
			"fix outside the repository", commandFix, sqlTarget, dialogClient, map[string]string{"GET " + diffRoute: linkFix}, nil, "error", []string{},
			[]string{`Nullify has a fix for "SQL injection", but it names a file outside the repository. https://app.nullify.ai/findings?id=01SQL`},
		},
		{"link for the client", commandOpen, sqlTarget, dialogClient, nil, nil, "ok", []string{}, []string{}},
		{"link in a message", commandOpen, sqlTarget, trustedClient, nil, nil, "ok", []string{}, []string{"Open the finding in Nullify: https://app.nullify.ai/findings?id=01SQL"}},
		{
			"explain in a message", commandExplain, sqlTarget, trustedClient, map[string]string{"GET /sast/findings/01SQL/triage": `{"finding":{"triage":{"title":"Login","description":"It is real."}}}`}, nil,
			"ok", []string{}, []string{"Login\n\nIt is real.\n\nhttps://app.nullify.ai/findings?id=01SQL"},
		},
		{"refresh", commandRefresh, "", dialogClient, nil, nil, "ok", []string{}, []string{}},
	}
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &fakeAPI{answers: map[string]string{"POST /admin/findings": appRows}}
			for route, answer := range tt.answers {
				backend.answers[route] = answer
			}
			e := openEditor(t, Config{Git: git, Connect: backend.connect})
			e.initialize(dir, tt.client)
			e.send(`"id":0,"method":"nullify/findings"`)
			e.reply(0.0)

			e.send(`"id":1,"method":"workspace/executeCommand","params":{"command":%q,"arguments":[%s]}`, tt.command, tt.arguments)
			for _, reply := range tt.replies {
				question := e.next("request of the server", func(m map[string]any) bool { return m["method"] != nil && m["id"] != nil })
				e.send(`"id":%q,%s`, question["id"], reply)
			}
			require.Equal(t, tt.want, outcome(e.reply(1.0)))
			require.Equal(t, tt.writes, backend.writes())
			require.Equal(t, tt.messages, e.messagesShown())
		})
	}
}

// outcome is the status of a command result, or the code of its error.
func outcome(reply map[string]any) any {
	if failure, ok := reply["error"].(map[string]any); ok {
		return failure["code"]
	}
	return reply["result"].(map[string]any)["status"]
}

func TestFixEditUsesTheOpenDocument(t *testing.T) {
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	backend := &fakeAPI{answers: map[string]string{"POST /admin/findings": appRows, "GET " + diffRoute: readyFix}}
	e := openEditor(t, Config{Git: git, Connect: backend.connect})
	e.initialize(dir, dialogClient)
	uri := uriOfPath(filepath.ToSlash(dir)) + "/src/app.py"
	e.open(uri, 7, appSource)
	e.published(7, 1)

	e.send(`"id":1,"method":"workspace/executeCommand","params":{"command":"nullify.fixFinding","arguments":[%s]}`, sqlTarget)
	got, err := json.Marshal(e.reply(1.0)["result"])
	require.NoError(t, err)
	require.JSONEq(t, `{"status":"ready","message":"Nullify has a fix for \"SQL injection\".","title":"Use a parameter","explanation":"The name is data now.",
"url":"https://app.nullify.ai/findings?id=01SQL","files":["src/app.py"],"edit":{"documentChanges":[{"textDocument":{"uri":`+quote(uri)+`,"version":7},
"edits":[{"range":{"start":{"line":3,"character":0},"end":{"line":4,"character":0}},"newText":"    db.run(\"select ?\", name)\n"}]}]}}`, string(got))
}

func TestOneCommandRunsOnce(t *testing.T) {
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	backend := &fakeAPI{answers: map[string]string{"POST " + ticketRoute: `{"ticket":{}}`}, hold: make(chan struct{})}
	e := openEditor(t, Config{Git: git, Connect: backend.connect})
	e.initialize(dir, dialogClient)

	const create = `"id":%d,"method":"workspace/executeCommand","params":{"command":"nullify.createTicket","arguments":[%s]}`
	e.send(create, 1, sqlTarget)
	e.send(`"method":"$/cancelRequest","params":{"id":1}`)
	require.Equal(t, float64(codeRequestCancelled), outcome(e.reply(1.0)))
	e.send(create, 2, sqlTarget)
	require.Equal(t, "busy", outcome(e.reply(2.0)))
	close(backend.hold)
	e.next("ticket message", func(m map[string]any) bool {
		params, _ := m["params"].(map[string]any)
		return params["message"] == "Nullify: created the ticket for this finding."
	})
	require.Equal(t, []string{"POST " + ticketRoute + " {}"}, backend.writes())
}
