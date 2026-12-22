package operator

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// signInCheck is the row of the database roles that sign in with a password.
const signInCheck = "postgres sign-in"

// authenticationFailed is the text of PostgreSQL for a wrong password. It is
// the same for a role that does not exist.
const authenticationFailed = "password authentication failed"

// connectDenied is the text of PostgreSQL for a role that signed in and has no
// access to the database.
const connectDenied = "permission denied for database"

// checkRoleSignIns signs in as each database role of the Pods, with the
// password that the Pods read. The other checks of the database sign in as the
// owner, so they pass with a wrong password of a workload. No row holds a
// password.
func checkRoleSignIns(ctx context.Context, k *kube, box *toolbox, values *chartValues, r *report) {
	passwords := values.facts.PostgresPasswords
	if values.facts.ReadonlyPostgres.TokenAuth || passwords.Secret == "" {
		return
	}
	_, data, found, err := readSecret(ctx, k, passwords.Secret)
	if err != nil {
		r.notChecked(signInCheck, "the passwords of the database roles cannot be read: "+err.Error(), "give your account get on Secrets in the namespace of the release, then run the same command again")
		return
	}
	if !found {
		r.add(checkResult{check: signInCheck, status: statusFail, detail: "Secret " + passwords.Secret + ", which has the passwords of the database roles, does not exist",
			fix: "restore the Secret from a backup: nullify selfhosted restore --from <backup> --secrets-key <key> --secrets-only --only-missing"})
		return
	}

	signedIn := 0
	for _, key := range slices.Sorted(maps.Keys(passwords.Items)) {
		role := passwords.Items[key]
		for _, host := range signInHosts(values, key) {
			result := signInResult(k, values, key, role, host, box.signIn(ctx, role, host, data[key]))
			if result.status == statusPass {
				signedIn++
				continue
			}
			r.add(result)
		}
	}
	if signedIn > 0 {
		r.pass(signInCheck, fmt.Sprintf("%d sign-ins with the passwords of Secret %s work", signedIn, passwords.Secret))
	}
}

// signInHosts returns the servers on which the role of a key signs in. An empty
// host is the server of the app database. The owner has checks of its own.
func signInHosts(values *chartValues, key string) []string {
	switch {
	case key == "owner-password":
		return nil
	case strings.HasPrefix(key, "vulndb-"):
		if !values.Advanced.VulnDatabase.Enabled {
			return nil
		}
		return []string{databaseHost(values, values.Advanced.PostgreSQL.Databases.VulnDatabase)}
	}
	hosts := []string{""}
	if runtime := values.runtimeServer(); runtime != "" {
		hosts = append(hosts, runtime)
	}
	return hosts
}

// signIn runs one query as role. The password goes through the standard input,
// so it is in no argument, no environment of the Pod and no error.
func (t *toolbox) signIn(ctx context.Context, role, host string, password []byte) error {
	command := []string{"exec", "-i", t.pod, "-c", toolboxContainer, "--", "sh", "-c", masterPsql, "sh", "-w", "-XAtq", "--username=" + role}
	if host != "" {
		command = append(command, "--host="+host)
	}
	limited, cancel := context.WithTimeout(ctx, execLimit)
	defer cancel()
	_, err := capture(limited, strings.NewReader(strings.TrimRight(string(password), "\r\n")+"\nSELECT 1;\n"), "kubectl exec", "kubectl",
		t.k.kubectlArgs(append([]string{"--namespace", t.k.namespace}, command...))...)
	return execTimeout(ctx, limited, t.pod, err)
}

// signInResult judges the sign-in of role on host.
func signInResult(k *kube, values *chartValues, key, role, host string, err error) checkResult {
	secret := values.facts.PostgresPasswords.Secret
	server := firstNonEmpty(host, values.facts.PostgresHost, "the PostgreSQL of the release")
	switch {
	case err == nil, strings.Contains(err.Error(), connectDenied):
		return checkResult{check: signInCheck, status: statusPass}
	case strings.Contains(err.Error(), authenticationFailed):
		return checkResult{check: signInCheck, status: statusFail,
			detail: fmt.Sprintf("%s refuses the password of role %s, which the Pods read from key %s of Secret %s: the Pods that use this role do not get ready", server, role, key, secret),
			fix:    fmt.Sprintf("give the role the password of the Secret: %s. If the Secret has the wrong password, correct key %s of Secret %s instead; the Pods read it again in about a minute", setPasswordCommand(k, values, key, role, server), key, secret)}
	case errors.Is(err, ErrConnectionLost), !strings.Contains(err.Error(), remoteExit):
		return dialNotTested(signInCheck, "role "+role+" on "+server, err)
	}
	return checkResult{check: signInCheck, status: statusFail, detail: fmt.Sprintf("role %s cannot sign in on %s with key %s of Secret %s: %v", role, server, key, secret, err),
		fix: "correct what the message names; nullify selfhosted logs api shows the same error of the Pods"}
}

// setPasswordCommand returns the command that gives role the password of the
// Secret. The password goes from kubectl to psql: no person sees it, and no
// argument has it.
func setPasswordCommand(k *kube, values *chartValues, key, role, server string) string {
	read := k.kubectlHint(fmt.Sprintf(`get secret %s -o go-template='ALTER ROLE "%s" PASSWORD $nullify${{index .data "%s" | base64decode}}$nullify$;'`, values.facts.PostgresPasswords.Secret, role, key))
	psql := " -- psql -X -v ON_ERROR_STOP=1 -d postgres -U "
	if values.UsesBundledPostgres() {
		owner := firstNonEmpty(values.facts.PostgresPasswords.Items["owner-password"], "postgres")
		return read + " | " + k.kubectlHint("exec -i statefulset/"+name(k.release, "postgresql")+psql+owner)
	}
	if values.UsesCNPG() {
		service, _, _ := strings.Cut(server, ".")
		return read + " | " + k.kubectlHint("exec -i service/"+service+psql+"postgres")
	}
	port := firstNonEmpty(string(values.PostgreSQL.External.Port), "5432")
	return read + ` | psql -X -v ON_ERROR_STOP=1 "host=` + server + ` port=` + port + ` dbname=postgres user=<administrator>"`
}
