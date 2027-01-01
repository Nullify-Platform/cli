package operator

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// sessionDrainLimit is how long the sessions of stopped workloads may stay on
// an external server before they count as sessions of another installation.
const sessionDrainLimit = time.Minute

// targetSessionsSQL names the sessions of the roles of a release on
// databases. Two installations on one server use the same databases and
// roles, so after the workloads of this release stopped, or before it exists,
// each of these sessions belongs to another installation.
const targetSessionsSQL = `SELECT format('%s on database %s (pid %s, user %s)', coalesce(nullif(application_name, ''), 'unnamed client'), datname, pid, usename)
FROM pg_stat_activity
WHERE datname = ANY (string_to_array(:'databases', ',')) AND pid <> pg_backend_pid()
  AND (usename = current_user OR usename = ANY (string_to_array(:'roles', ',')))
ORDER BY datname, pid;
`

// masterSessionsSQL lists the sessions of the roles of the release, as the
// master user. The sessions of the master user itself do not count.
const masterSessionsSQL = `SELECT format('%s on database %s (pid %s, user %s)', coalesce(nullif(application_name, ''), 'unnamed client'), datname, pid, usename)
FROM pg_stat_activity
WHERE datname = ANY (string_to_array(:'databases', ',')) AND pid <> pg_backend_pid()
  AND usename = ANY (string_to_array(:'roles', ','))
ORDER BY datname, pid;
`

// masterPsql runs psql as the master user. The password comes on the first
// line of the input, so that it is in no argument and no environment of the
// Pod.
const masterPsql = `IFS= read -r PGPASSWORD && export PGPASSWORD && exec psql "$@"`

// presentDatabasesSQL names the databases of a list that the server has.
const presentDatabasesSQL = `SELECT datname FROM pg_database WHERE datname = ANY (string_to_array(:'databases', ',')) ORDER BY datname;
`

// databaseContentSQL prints the number of tables that no extension owns, and
// then the install ids whose licence state the database holds, newest first.
const databaseContentSQL = `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p') AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
  AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e');
SELECT CASE WHEN to_regclass('billing_license_state') IS NULL THEN false ELSE has_table_privilege('billing_license_state', 'SELECT') END AS licensed \gset
\if :licensed
SELECT install_id FROM billing_license_state ORDER BY updated_at DESC;
\endif
`

// databaseServer is one PostgreSQL server of the release. An empty host is
// the server of the app database, which the Pod environment names.
type databaseServer struct {
	host      string
	databases []string
}

// databaseServers groups the databases of the release by their server.
func databaseServers(values *chartValues) []databaseServer {
	var servers []databaseServer
	add := func(host, database string) {
		i := slices.IndexFunc(servers, func(s databaseServer) bool { return s.host == host })
		if i < 0 {
			servers = append(servers, databaseServer{host: host})
			i = len(servers) - 1
		}
		servers[i].databases = append(servers[i].databases, database)
	}

	for _, database := range values.facts.Databases {
		host := databaseHost(values, database)
		if sameHost(host, values.facts.PostgresHost) {
			host = ""
		}
		add(host, database)
	}
	if runtime := values.runtimeServer(); runtime != "" {
		add(runtime, values.Advanced.PostgreSQL.Databases.App)
	}
	return servers
}

func sameHost(a, b string) bool {
	normal := func(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }
	return normal(a) == normal(b)
}

// databaseTarget names the cluster and the database servers that a restore, a
// rollback or a reset acts on.
func databaseTarget(k *kube, values *chartValues) string {
	var servers []string
	for _, server := range databaseServers(values) {
		servers = append(servers, fmt.Sprintf("%s on %s", strings.Join(server.databases, ", "), firstNonEmpty(server.host, values.facts.PostgresHost, "the PostgreSQL of the release")))
	}
	return fmt.Sprintf("Target: cluster context %s, namespace %s, databases %s", firstNonEmpty(k.context, "(current)"), k.namespace, strings.Join(servers, "; "))
}

// databaseContent is what a target database holds before a restore.
type databaseContent struct {
	host, database string
	tables         int
	installIDs     []string
}

// parseDatabaseContent reads the output of databaseContentSQL.
func parseDatabaseContent(out string) (int, []string, error) {
	lines := strings.Fields(out)
	if len(lines) == 0 {
		return 0, nil, fmt.Errorf("%w: the database did not answer how many tables it holds", ErrCommand)
	}
	tables, err := strconv.Atoi(lines[0])
	if err != nil {
		return 0, nil, fmt.Errorf("%w: read the number of tables: %w", ErrCommand, err)
	}
	return tables, lines[1:], nil
}

// restoreTargetState is the release that a restore writes to.
type restoreTargetState struct {
	installed bool
	// installID is the install id of the release in the cluster.
	installID string
	// rehearsal demands empty databases. Only a release that does not exist has none of its own.
	rehearsal bool
	// replaceInstallation is the installation that the operator typed.
	replaceInstallation string
	// install is a new install that makes new install keys, not a restore.
	install bool
}

// checkContent refuses to replace the data of another installation. A release
// that does not exist owns no data: the install id of its backup is the one
// of production, so an equal install id proves nothing then.
func (s restoreTargetState) checkContent(contents []databaseContent) error {
	var used []string
	var owner, firstHost string
	for _, c := range contents {
		foreign := c.installIDs
		if s.installed && slices.Contains(foreign, s.installID) {
			foreign = nil
		}
		if len(foreign) == 0 && (s.installed || c.tables == 0) {
			continue
		}

		used = append(used, fmt.Sprintf("%s on %s (%d tables)", c.database, c.host, c.tables))
		firstHost = firstNonEmpty(firstHost, c.host)
		if len(foreign) > 0 {
			owner = firstNonEmpty(owner, foreign[0])
		}
	}
	owner = firstNonEmpty(owner, firstHost)
	if len(used) == 0 || !s.rehearsal && s.replaceInstallation == owner {
		return nil
	}

	what := fmt.Sprintf("installation %s has data in database %s", owner, strings.Join(used, ", "))
	if s.install {
		return fmt.Errorf("%w: %s. The install would make new install keys, which cannot read the credentials that this data holds. "+
			"To install that installation again, put its keys back first with nullify selfhosted restore --from <backup> --secrets-only, then run the same command again. "+
			"To keep that installation, give this install other databases in postgresql.external. "+
			"To install over that data and lose the credentials that it holds, stop that installation and add --replace-installation %s. Nothing changed in the databases, and the install keys were not made", ErrOtherInstallation, what, owner)
	}
	if s.rehearsal {
		return fmt.Errorf("%w: %s. A rehearsal needs empty databases on another server: change postgresql.external in the values file of -f. Nothing changed", ErrOtherInstallation, what)
	}
	return fmt.Errorf("%w: %s. A restore deletes that data for good. To keep it, restore into other databases. "+
		"To replace it, stop that installation and add --replace-installation %s. Nothing changed", ErrOtherInstallation, what, owner)
}

// checkRestoreDatabases asks the external database servers of a restore,
// before anything changes, whether another installation uses them. The
// databases in the cluster belong to the release. It also asks the servers
// whether the dumps of loaded, the databases that the restore replaces, fit.
func checkRestoreDatabases(ctx context.Context, k *kube, values *chartValues, o restoreOptions, installed bool, installArgs []string, secrets []savedSecret, loaded []string) error {
	if !values.UsesExternalPostgres() {
		return nil
	}

	state := restoreTargetState{installed: installed, rehearsal: o.rehearsal && !installed, replaceInstallation: o.replaceInstallation}
	box, remove, err := restoreCheckPod(ctx, k, values, installed, installArgs, secrets)
	if err != nil {
		return fmt.Errorf("%w. The restore asks the databases first whether another installation uses them. Nothing changed", err)
	}
	defer remove()
	if installed {
		generated := firstNonEmpty(values.Advanced.Secrets.GeneratedSecret, values.facts.GeneratedSecret, name(k.release, "generated"))
		_, data, found, err := readSecret(ctx, k, generated)
		if err != nil {
			return err
		}
		if !found {
			data = savedSecretData(secrets, generated)
		}
		state.installID = strings.TrimSpace(string(data["install-id"]))
	}

	contents, err := targetContents(ctx, box, values, installed, restoreSessions, "Nothing changed")
	if err != nil {
		return err
	}
	if err := state.checkContent(contents); err != nil {
		return err
	}
	for _, database := range loaded {
		if !slices.Contains(values.facts.Databases, database) {
			continue
		}
		toc, err := box.dumpTOC(ctx, filepath.Join(o.from, "databases", database+".dump"))
		if err != nil {
			return fmt.Errorf("read the table of contents of the dump of %s: %w. Nothing changed", database, err)
		}
		problems, err := checkDumpTarget(ctx, box, values, database, toc)
		if err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%w: the dump of database %s does not fit the server: %s. Nothing changed. Correct this on the server, then check it with: nullify selfhosted backup verify %s", ErrBackupNotFit, database, strings.Join(problems, "; "), o.from)
		}
	}
	return nil
}

// checkInstallDatabases asks the external database servers of a release
// that has no install keys yet whether another installation has data there.
// New install keys cannot read the credentials that such data holds. Before
// a bootstrap Job makes the roles, no role of the release can sign in: the
// check then signs in as master, the master user of setup, or the master user
// of the Secret that postgresql.external.bootstrap.masterSecret names, to the
// database of postgresql.external.bootstrap.database. When that Secret is
// missing or has no password, the roles of the release sign in, as on a
// release that has them already. When they cannot sign in either, the install
// stops and says how to give the master user again.
func checkInstallDatabases(ctx context.Context, k *kube, values *chartValues, installArgs []string, master *postgresBootstrap, replaceInstallation string) error {
	if !values.UsesExternalPostgres() {
		return nil
	}
	var missingMaster string
	if secret := values.PostgreSQL.External.Bootstrap.MasterSecret; master == nil && secret != "" {
		var err error
		if master, missingMaster, err = masterFromSecret(ctx, k, values); err != nil {
			return err
		}
	}

	box, remove, err := restoreCheckPod(ctx, k, values, false, installArgs, nil)
	if err != nil {
		return fmt.Errorf("%w. The install asks the databases first whether another installation has data there. Nothing changed in the databases, and the install keys were not made", err)
	}
	defer remove()
	box.tokenAuth = values.facts.ReadonlyPostgres.TokenAuth
	box.master = master

	contents, err := targetContents(ctx, box, values, false, installSessions, "Nothing changed in the databases, and the install keys were not made")
	if missingMaster != "" && err != nil {
		secret := values.PostgreSQL.External.Bootstrap.MasterSecret
		return fmt.Errorf("%w. Secret %s, which postgresql.external.bootstrap.masterSecret names, %s, so the install asked the databases as the roles of the release, which the bootstrap Job has not made yet. "+
			"Make Secret %s again with the keys username and password of the master user, or run nullify selfhosted setup with --postgres-master-password or postgresql.external.bootstrap.masterPasswordSecretArn. Nothing changed in the databases, and the install keys were not made",
			err, secret, missingMaster, secret)
	}
	if err != nil {
		return err
	}
	return restoreTargetState{install: true, replaceInstallation: replaceInstallation}.checkContent(contents)
}

// targetContents reads what the target databases of the release hold. For a
// release that is not installed it reads only the databases that exist, and
// refuses when the roles of the release have sessions on them.
func targetContents(ctx context.Context, box *toolbox, values *chartValues, installed bool, action, state string) ([]databaseContent, error) {
	var contents []databaseContent
	serverDatabase := "postgres"
	if box.master != nil {
		serverDatabase = firstNonEmpty(values.PostgreSQL.External.Bootstrap.Database, "postgres")
	}
	for _, server := range databaseServers(values) {
		host := firstNonEmpty(server.host, values.facts.PostgresHost)
		if !installed {
			sessionsSQL := targetSessionsSQL
			if box.master != nil {
				sessionsSQL = masterSessionsSQL
			}
			sessions, err := box.serverQuery(ctx, values, server, serverDatabase, sessionsSQL)
			if err != nil {
				return nil, fmt.Errorf("read the sessions of the databases on %s: %w", host, err)
			}
			if sessions != "" {
				return nil, otherSessionsError(host, sessions, action, state)
			}
		}

		present := server.databases
		if !installed {
			out, err := box.serverQuery(ctx, values, server, serverDatabase, presentDatabasesSQL)
			if err != nil {
				return nil, fmt.Errorf("list the databases on %s: %w", host, err)
			}
			present = strings.Fields(out)
		}
		for _, database := range present {
			out, err := box.serverQuery(ctx, values, server, database, databaseContentSQL)
			if err != nil {
				return nil, fmt.Errorf("read what database %s on %s holds: %w", database, host, err)
			}
			content := databaseContent{host: host, database: database}
			if content.tables, content.installIDs, err = parseDatabaseContent(out); err != nil {
				return nil, fmt.Errorf("database %s on %s: %w", database, host, err)
			}
			contents = append(contents, content)
		}
	}
	return contents, nil
}

// savedSecretData returns the decoded data of a Secret of the backup, which a
// restore puts back when the release lost it.
func savedSecretData(secrets []savedSecret, secretName string) map[string][]byte {
	data := map[string][]byte{}
	for _, secret := range secrets {
		if secret.Metadata.Name != secretName {
			continue
		}
		for key, encoded := range secret.Data {
			if value, err := base64.StdEncoding.DecodeString(encoded); err == nil {
				data[key] = value
			}
		}
	}
	return data
}

// replaceInstallationUsage is the help of --replace-installation of install
// and setup.
const replaceInstallationUsage = "install over the data that another installation has in the target databases, with new install keys that cannot read the credentials in it: the install id or the server that the refusal names"

// restoreSessions and installSessions say what a session of another
// installation puts at risk.
const (
	restoreSessions = "A restore would delete the data of a running installation"
	installSessions = "An install would make new install keys for the data of a running installation"
)

func otherSessionsError(host, sessions, action, state string) error {
	return fmt.Errorf("%w: these sessions are open on %s: %s. %s. "+
		"Stop that installation, then run the same command again. A workload that was killed can leave a session until its query ends: when you know that no installation is connected, "+
		"end the session as an administrator of the server with SELECT pg_terminate_backend(<pid>). No flag skips this. %s",
		ErrOtherInstallation, host, strings.ReplaceAll(sessions, "\n", ", "), action, state)
}

// checkNoForeignSessions waits until the sessions of the stopped workloads
// are gone from the external databases, and refuses when a session stays.
// checkTemporalStopped checks the Temporal databases.
func checkNoForeignSessions(ctx context.Context, k *kube, values *chartValues) error {
	if !values.UsesExternalPostgres() || len(values.facts.Databases) == 0 {
		return nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	temporal := temporalDatabases(values)
	for _, server := range databaseServers(values) {
		server.databases = slices.DeleteFunc(server.databases, func(database string) bool { return slices.Contains(temporal, database) })
		if len(server.databases) == 0 {
			continue
		}
		host := firstNonEmpty(server.host, values.facts.PostgresHost)
		for deadline := time.Now().Add(sessionDrainLimit); ; {
			sessions, err := box.serverQuery(ctx, values, server, server.databases[0], targetSessionsSQL)
			if err != nil {
				return fmt.Errorf("read the sessions of the databases on %s: %w", host, err)
			}
			if sessions == "" {
				break
			}
			if time.Now().After(deadline) {
				return otherSessionsError(host, sessions, restoreSessions, "The databases are unchanged")
			}
			if err := sleep(ctx, pollInterval); err != nil {
				return err
			}
		}
	}
	return nil
}

// serverQuery runs a query of the guard on one server and returns its rows.
func (t *toolbox) serverQuery(ctx context.Context, values *chartValues, server databaseServer, database, query string) (string, error) {
	psql := []string{"psql"}
	roles := writingRoles(values)
	input := query
	switch {
	case t.master != nil:
		psql = []string{"sh", "-c", masterPsql, "sh", "--username=" + t.master.user}
		roles = append(roles, firstNonEmpty(values.PostgreSQL.External.OwnerUser, "postgres"))
		input = t.master.password + "\n" + query
	case t.tokenAuth:
		psql = []string{"/usr/local/bin/schema-runner", "--psql"}
	}
	command := append(psql, "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "databases="+strings.Join(server.databases, ","),
		"-v", "roles="+strings.Join(roles, ","), "--dbname="+database)
	if server.host != "" {
		command = append(command, "--host="+server.host)
	}

	var out strings.Builder
	limited, cancel := context.WithTimeout(ctx, execLimit)
	defer cancel()
	err := t.exec(limited, strings.NewReader(input), &out, command...)
	return strings.TrimSpace(out.String()), execTimeout(ctx, limited, t.pod, err)
}

// writingRoles are the roles of the workloads that write to the databases.
func writingRoles(values *chartValues) []string {
	roles := values.Advanced.PostgreSQL.Roles
	names := []string{roles.App, roles.VulnDatabaseApp, roles.Temporal, roles.PkgfirewallGateway}
	names = append(names, slices.Collect(maps.Values(roles.Workloads))...)
	names = slices.DeleteFunc(names, func(role string) bool { return role == "" })
	slices.Sort(names)
	return slices.Compact(names)
}

// restoreCheckPod starts the Pod that asks the databases. A release that does
// not exist has no api Deployment, so the Pod then is the preflight Pod of the
// chart, with copies of the saved Secrets that the function it returns removes.
func restoreCheckPod(ctx context.Context, k *kube, values *chartValues, installed bool, installArgs []string, secrets []savedSecret) (*toolbox, func(), error) {
	if installed {
		box, err := startToolbox(ctx, k, values)
		if err != nil {
			return nil, nil, err
		}
		return box, func() { box.stop(ctx) }, nil
	}

	plan, err := dryRun(ctx, k, append(slices.Clone(installArgs), "--set", "advanced.preflight.enabled=true")...)
	if err != nil {
		return nil, nil, err
	}
	planned, err := plan.values(k.release)
	if err != nil {
		return nil, nil, err
	}
	pod, _, objects, err := plannedPreflight(planned.hooks, k.release)
	if err != nil {
		return nil, nil, err
	}
	if pod == nil {
		return nil, nil, fmt.Errorf("%w: the chart has no preflight Job", ErrCommand)
	}
	if err := addOwnerEnv(pod, values.facts.PostgresEnv); err != nil {
		return nil, nil, err
	}
	addSavedSecrets(pod, objects, secrets)

	if err := ensureNamespace(ctx, k); err != nil {
		return nil, nil, err
	}
	if err := checkPodReferences(ctx, k, values, pod, objects); err != nil {
		return nil, nil, err
	}
	remove, err := createHookObjects(ctx, k, objects)
	if err != nil {
		remove()
		return nil, nil, err
	}
	box, err := startPod(ctx, k, pod)
	if err != nil {
		remove()
		return nil, nil, err
	}
	return box, func() { box.stop(ctx); remove() }, nil
}

// addOwnerEnv gives the preflight Pod the psql environment of the owner role.
func addOwnerEnv(pod map[string]any, env []any) error {
	spec, _ := pod["spec"].(map[string]any)
	container := namedContainer(spec, "containers", toolboxContainer)
	if container == nil || len(env) == 0 {
		return fmt.Errorf("%w: the chart does not say how the owner role signs in to the database", ErrCommand)
	}
	names := map[any]bool{}
	for _, variable := range env {
		v, _ := variable.(map[string]any)
		names[v["name"]] = true
	}
	kept := slices.DeleteFunc(slices.Clone(anyList(container["env"])), func(variable any) bool {
		v, _ := variable.(map[string]any)
		return names[v["name"]]
	})
	container["env"] = append(kept, env...)
	return nil
}

// addSavedSecrets adds the Secrets of the backup that the Pod needs to the
// objects to create. createHookObjects keeps a Secret that exists.
func addSavedSecrets(pod map[string]any, objects map[string]map[string]any, secrets []savedSecret) {
	spec, _ := pod["spec"].(map[string]any)
	needed := podReferences(spec)
	for _, secret := range secrets {
		ref := "secret/" + secret.Metadata.Name
		if !slices.Contains(needed, ref) || objects[ref] != nil {
			continue
		}
		objects[ref] = map[string]any{"apiVersion": "v1", "kind": "Secret", "type": secret.Type,
			"metadata": map[string]any{"name": secret.Metadata.Name}, "data": secret.Data}
	}
}

// checkPodReferences refuses when neither the cluster nor objects hold
// something that the Pod needs to start.
func checkPodReferences(ctx context.Context, k *kube, values *chartValues, pod map[string]any, objects map[string]map[string]any) error {
	spec, _ := pod["spec"].(map[string]any)
	missing, err := missingReferences(ctx, k, spec, objects)
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%w: the Pod that asks the databases needs %s, which is neither in the backup nor in namespace %s. Create it as for the first install, then run the same command again%s",
		ErrReleaseMissing, strings.Join(missing, ", "), k.namespace, pullSecretStep(k, values, missing)+podSecretSteps(k, values, spec, missing))
}

// pullSecretStep tells how to make the image pull Secret when it is one of
// missing, because the first secrets init on an external PostgreSQL needs it.
func pullSecretStep(k *kube, values *chartValues, missing []string) string {
	credentials := values.Advanced.Images.PullCredentials
	managed := firstNonEmpty(credentials.SecretName, name(k.release, "registry"))
	if credentials.Enabled && slices.Contains(missing, "secret/"+managed) {
		return fmt.Sprintf(". Make Secret %s with nullify selfhosted license pull-secret --license-file %s --token-service-url %s --secret %s --apply",
			managed, LicenseFileName, firstNonEmpty(credentials.TokenServiceURL, "<url>"), managed)
	}
	for _, secret := range values.Advanced.Images.PullSecrets {
		if slices.Contains(missing, "secret/"+secret.Name) {
			return fmt.Sprintf(". Make Secret %s with %s", secret.Name, makePullSecret(k, secret.Name))
		}
	}
	return ""
}

func makePullSecret(k *kube, secret string) string {
	return k.kubectlHint("create secret docker-registry " + secret + " --docker-server <registry> --docker-username <user> --docker-password <password>")
}

// secretCommand makes a Secret from files. It leaves out the newline at the end
// of a file, which would become part of the value.
func secretCommand(k *kube, secret string, keys []string) string {
	command := "create secret generic " + secret
	for _, key := range keys {
		command += fmt.Sprintf(` --from-file=%s=<(printf %%s "$(cat <file with the value>)")`, key)
	}
	return k.kubectlHint(command)
}

// podSecretSteps tells how to make each Secret of missing that the Pod reads
// keys of, such as the role passwords of an external PostgreSQL. It leaves out
// the Secrets that secrets init makes.
func podSecretSteps(k *kube, values *chartValues, spec map[string]any, missing []string) string {
	owned := map[string]bool{}
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		owned[plan.name] = plan.owned
	}

	var steps strings.Builder
	for _, ref := range missing {
		kind, secret, _ := strings.Cut(ref, "/")
		keys, _ := podKeys(spec, kind, secret)
		if kind != "secret" || owned[secret] || len(keys) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(&steps, ". Make Secret %s with %s (in bash or zsh, so that the newline at the end of a file does not become part of the value)", secret, secretCommand(k, secret, keys))
	}
	return steps.String()
}

// podKeys returns the keys of a Secret or a ConfigMap that a Pod mounts by name
// or reads into its environment, and cannot start without. whole is true when
// the Pod also takes the object as a whole, so it can read other keys of it.
func podKeys(spec map[string]any, kind, object string) (keys []string, whole bool) {
	volumeField, volumeName, envField := "secret", "secretName", "secretKeyRef"
	if kind == "configmap" {
		volumeField, volumeName, envField = "configMap", "name", "configMapKeyRef"
	}
	add := func(source any, field string, items ...any) {
		ref, _ := source.(map[string]any)
		if ref[field] != object || ref["optional"] == true {
			return
		}
		named := false
		for _, item := range append(items, anyList(ref["items"])...) {
			entry, _ := item.(map[string]any)
			if key, _ := entry["key"].(string); key != "" {
				keys, named = append(keys, key), true
			}
		}
		whole = whole || !named
	}
	for _, volume := range anyList(spec["volumes"]) {
		v, _ := volume.(map[string]any)
		add(v[volumeField], volumeName)
		projected, _ := v["projected"].(map[string]any)
		for _, source := range anyList(projected["sources"]) {
			s, _ := source.(map[string]any)
			add(s[volumeField], "name")
		}
	}
	for _, item := range anyList(spec["containers"]) {
		container, _ := item.(map[string]any)
		for _, variable := range anyList(container["env"]) {
			v, _ := variable.(map[string]any)
			from, _ := v["valueFrom"].(map[string]any)
			add(from[envField], "name", from[envField])
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), whole
}

// postgresArchive returns the path of the PostgreSQL archive of the release,
// which is empty when CloudNativePG archives nothing.
func (v *chartValues) postgresArchive() string {
	if !v.UsesCNPG() {
		return ""
	}
	return strings.TrimRight(v.PostgreSQL.CloudNativePG.Backup.DestinationPath, "/")
}

// sharedBackupWarning names the backup stores that a release restored on a
// cluster without it uses together with the installation of the backup. Its
// PostgreSQL archive goes to the folder newArchive, apart from the one of that
// installation. It is empty when the release makes no scheduled backups.
func sharedBackupWarning(k *kube, target *chartValues, newArchive string) string {
	var stores []string
	if store := target.Advanced.Backup; store.Enabled && store.Bucket != "" {
		stores = append(stores, "The restored release writes its scheduled backups to bucket "+store.Bucket+" and deletes expired backups there, as the installation of the backup does. "+
			"If that installation still exists, do not add --apply: use --rehearsal with -f and other backup stores")
	}
	if path := target.postgresArchive(); path != "" {
		stores = append(stores, "The PostgreSQL archive of the restored release starts in the new folder "+newArchive+" of "+path+". The archive of the installation of the backup stays as it is")
	}
	if len(stores) == 0 {
		return ""
	}
	return fmt.Sprintf("WARNING: release %s is not on this cluster. %s", k.release, strings.Join(stores, ". "))
}

// checkRehearsal refuses a rehearsal that would use a database server, a
// bucket or the PostgreSQL archive of the backup's installation. Another
// database on the same server is not enough: the migrations set the passwords
// of roles, which databases share.
func checkRehearsal(target, backup *chartValues) error {
	if target.UsesExternalPostgres() && backup.UsesExternalPostgres() {
		for _, server := range databaseServers(target) {
			host := firstNonEmpty(server.host, target.facts.PostgresHost)
			for _, production := range databaseServers(backup) {
				if sameHost(host, firstNonEmpty(production.host, backup.facts.PostgresHost)) {
					return fmt.Errorf("%w: the rehearsal would use the database server %s of the backup. Set postgresql.external to another server in the values file of -f. Nothing changed", ErrOtherInstallation, host)
				}
			}
		}
	}

	if !target.objectStoreInternal() && !backup.objectStoreInternal() && sameObjectStoreNamespace(target, backup) {
		production := slices.Collect(maps.Values(backup.facts.Blob.Buckets))
		for _, bucket := range slices.Sorted(maps.Values(target.facts.Blob.Buckets)) {
			if slices.Contains(production, bucket) {
				return fmt.Errorf("%w: the rehearsal would write to bucket %s of the backup. Set objectStore.bucketPrefix or objectStore.external to other buckets in the values file of -f. Nothing changed", ErrOtherInstallation, bucket)
			}
		}
	}

	if store := target.Advanced.Backup; store.Enabled && store.Bucket != "" && store.Bucket == backup.Advanced.Backup.Bucket {
		return fmt.Errorf("%w: the rehearsal would write its scheduled backups to bucket %s of the backup. Set advanced.backup.enabled to false in the values file of -f. Nothing changed", ErrOtherInstallation, store.Bucket)
	}

	if path := target.postgresArchive(); path != "" && path == backup.postgresArchive() {
		return fmt.Errorf("%w: the rehearsal would write its PostgreSQL archive to %s of the backup and delete expired backups there. Set postgresql.cloudnativepg.backup.destinationPath to another path in the values file of -f. Nothing changed", ErrOtherInstallation, path)
	}
	return nil
}

func sameObjectStoreNamespace(a, b *chartValues) bool {
	if sameHost(a.facts.Blob.Endpoint, b.facts.Blob.Endpoint) {
		return true
	}
	nsA, nsB := globalBucketNamespace(a), globalBucketNamespace(b)
	return nsA != "" && nsA == nsB
}

func globalBucketNamespace(v *chartValues) string {
	switch strings.ToLower(v.ObjectStore.External.Provider) {
	case "s3", "gcs":
		return strings.ToLower(v.ObjectStore.External.Provider)
	}
	host := strings.ToLower(hostOf(v.facts.Blob.Endpoint))
	switch {
	case host == "s3.amazonaws.com" || (strings.HasPrefix(host, "s3.") && strings.HasSuffix(host, ".amazonaws.com")) || strings.HasSuffix(host, ".s3.amazonaws.com"):
		return "s3"
	case host == "storage.googleapis.com" || strings.HasSuffix(host, ".storage.googleapis.com"):
		return "gcs"
	}
	return ""
}

// planRehearsal checks the target of a rehearsal against the installation of
// the backup, whose values the chart renders, and against the licence.
func planRehearsal(ctx context.Context, k *kube, o restoreOptions, target *chartValues, secrets []savedSecret) error {
	plan, err := dryRun(ctx, k, restoreInstallArgs(k, o, nil)...)
	if err != nil {
		return fmt.Errorf("read the addresses of the installation of the backup: %w", err)
	}
	backup, err := plan.values(k.release)
	if err != nil {
		return err
	}
	if err := checkRehearsal(target, backup); err != nil {
		return err
	}
	return checkRehearsalLicense(ctx, k, o, target, backup, secrets)
}

// checkRehearsalLicense refuses values files that change a setting which the
// licence decides: the services stop when the two do not agree. The licence is
// the one of --license, of the cluster or of the backup, and without one
// nothing is checked. A setting that differs in the backup too is not a change
// of the files.
func checkRehearsalLicense(ctx context.Context, k *kube, o restoreOptions, target, backup *chartValues, secrets []savedSecret) error {
	if len(o.values) == 0 {
		return nil
	}
	secret := firstNonEmpty(target.License.ExistingSecret, name(k.release, "license"))
	claims, found, err := releaseLicense(ctx, k, o.license, secret)
	if err != nil {
		return err
	}
	if !found {
		raw := savedSecretData(secrets, firstNonEmpty(backup.License.ExistingSecret, name(k.release, "license")))[licenseSecretKey]
		if len(raw) == 0 {
			return nil
		}
		if claims, err = licenseClaims(raw); err != nil {
			return fmt.Errorf("read the licence of the backup: %w", err)
		}
	}
	settings, err := licenseSettings(claims)
	if err != nil {
		return err
	}

	before := licenseDrift(settings, backup.merged)
	var changed []string
	for _, setting := range settings {
		if option := setting.option(); slices.Contains(licenseDrift([]licenseSetting{setting}, target.merged), option) && !slices.Contains(before, option) {
			changed = append(changed, fmt.Sprintf("%s (the licence decides %q)", option, setting.value))
		}
	}
	if len(changed) > 0 {
		return fmt.Errorf("%w: the values files of -f change %s. Remove these settings from the files. Nothing changed", ErrLicenseConflict, strings.Join(changed, ", "))
	}
	return nil
}

// licenseTrackingSQL prints the tables with the licence state and the counted
// use of the install that the app database has.
const licenseTrackingSQL = "SELECT t FROM unnest(ARRAY['billing_license_state', 'billing_license_credit_use']) t WHERE to_regclass(t) IS NOT NULL"

// checkBackupTracksLicense refuses to restore the app database when the restore
// would drop its licence state or its counted use: the dump lacks a table that the
// database has, or the chart does not say how to keep them. It reads the
// database and the table of contents of the dump, and changes nothing.
func checkBackupTracksLicense(ctx context.Context, k *kube, values *chartValues, dir string, databases []string) error {
	app := values.Advanced.PostgreSQL.Databases.App
	if app == "" || !slices.Contains(databases, app) {
		return nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	var out bytes.Buffer
	if err := box.psql(ctx, nil, &out, append([]string{"-XAtqc", licenseTrackingSQL}, databaseArgs(values, app)...)...); err != nil {
		return fmt.Errorf("read the tables of database %s: %w", app, err)
	}
	tracked := strings.Fields(out.String())
	if len(tracked) == 0 {
		return nil
	}
	if sql := values.facts.LicenseStateSQL; sql.Keep == "" || sql.Merge == "" {
		return fmt.Errorf("%w: the chart of release %s has no SQL that keeps the licence state in a restore. Upgrade the chart first. Nothing changed", ErrInvalidOption, k.release)
	}

	toc, err := box.dumpTOC(ctx, filepath.Join(dir, "databases", app+".dump"))
	if err != nil {
		return fmt.Errorf("read the table of contents of the dump of %s: %w", app, err)
	}
	for _, line := range strings.Split(toc, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[3] == "TABLE" {
			tracked = slices.DeleteFunc(tracked, func(table string) bool { return table == fields[5] })
		}
	}
	if len(tracked) == 0 {
		return nil
	}
	return fmt.Errorf("%w: the backup predates licence tracking; restore a newer backup or contact Nullify. Nothing changed", ErrInvalidBackup)
}
