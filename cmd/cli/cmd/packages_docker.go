package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/spf13/cobra"
)

type dockerPackageOptions struct {
	ecosystem string
	host      string
	file      string
	digest    string
	tag       string
}

type dockerCredential struct {
	host  string
	id    string
	token string
}

type dockerBuilder struct {
	path     string
	revision int64
	locked   bool
}

type dockerMount struct {
	name   string
	target string
	config string
}

type dockerPlan struct {
	mounts  []dockerMount
	command string
}

func newPackagesDockerCommand() *cobra.Command {
	group := &cobra.Command{Use: "docker", Short: "Build reviewed Dockerfiles through the package gateway"}
	var ecosystem string
	plan := &cobra.Command{
		Use:   "plan",
		Short: "Print a Dockerfile dependency step without credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := packageDockerPlan(ecosystem, dockerCredential{})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), p.fragment())
			return err
		},
	}
	var opts dockerPackageOptions
	build := &cobra.Command{
		Use:   "build <context-directory>",
		Short: "Load an image using Buildx, a reviewed Dockerfile and CI credentials",
		Long:  "Build a trusted local project with the exact dependency step from docker plan. Set NULLIFY_PKG_DEVICE_ID and NULLIFY_PKG_TOKEN in a trusted job. Review the context, builder and Dockerfile before granting access. Set the Dockerfile digest and gateway in trusted CI configuration.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(cmd.Context())
			defer stop()
			return opts.build(ctx, args[0], cmd.OutOrStdout())
		},
	}
	const help = "Dependency client (npm, pypi, go, cargo or gem)"
	plan.Flags().StringVar(&ecosystem, "ecosystem", "", help)
	build.Flags().StringVar(&opts.ecosystem, "ecosystem", "", help)
	build.Flags().StringVar(&opts.host, "gateway", "", "Exact tenant gateway hostname, required unless managed")
	build.Flags().StringVar(&opts.file, "file", "Dockerfile", "Dockerfile path relative to the local context")
	build.Flags().StringVar(&opts.digest, "dockerfile-sha256", "", "SHA-256 of the reviewed Dockerfile from trusted configuration")
	build.Flags().StringVar(&opts.tag, "tag", "", "Image tag for the local Docker image store")
	group.AddCommand(plan, build)
	return group
}

func packageDockerPlan(ecosystem string, cred dockerCredential) (dockerPlan, error) {
	base := "https://" + cred.host
	auth := base64.StdEncoding.EncodeToString([]byte(cred.id + ":" + cred.token))
	netrc := fmt.Sprintf("machine %s login %s password %s\n", cred.host, cred.id, cred.token)
	switch ecosystem {
	case "npm":
		return dockerPlan{
			mounts:  []dockerMount{{"npmrc", "/run/secrets/nullify.npmrc", "registry=" + base + "/npm/\n//" + cred.host + "/npm/:_auth=" + auth + "\n"}},
			command: "NPM_CONFIG_USERCONFIG=/run/secrets/nullify.npmrc npm ci --ignore-scripts --no-audit --no-fund",
		}, nil
	case "pypi":
		return dockerPlan{
			mounts: []dockerMount{
				{"pip", "/run/secrets/nullify-pip.conf", "[global]\nindex-url = " + base + "/pypi/simple/\n"},
				{"netrc", "/run/secrets/nullify.netrc", netrc},
			},
			command: "PIP_INDEX_URL= PIP_EXTRA_INDEX_URL= PIP_CONFIG_FILE=/run/secrets/nullify-pip.conf NETRC=/run/secrets/nullify.netrc pip install --no-input --disable-pip-version-check --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt",
		}, nil
	case "go":
		return dockerPlan{
			mounts: []dockerMount{
				{"go-proxy", "/run/secrets/nullify-go-proxy", base + "/go/\n"},
				{"netrc", "/run/secrets/nullify.netrc", netrc},
			},
			command: `read -r proxy < /run/secrets/nullify-go-proxy && GOENV=off GOAUTH=netrc NETRC=/run/secrets/nullify.netrc GOPROXY="$proxy" GOSUMDB="sum.golang.org ${proxy}sumdb/sum.golang.org" GONOPROXY=none GONOSUMDB=none GOVCS="*:off" GOWORK=off GOTOOLCHAIN=local go mod download`,
		}, nil
	case "cargo":
		return dockerPlan{
			mounts: []dockerMount{
				{"cargo-config", "/opt/nullify-cargo/config.toml", "[source.crates-io]\nreplace-with = \"nullify\"\n[registries.nullify]\nindex = \"sparse+" + base + "/cargo/\"\ncredential-provider = \"cargo:token\"\n"},
				{"cargo-auth", "/opt/nullify-cargo/credentials.toml", "[registries.nullify]\ntoken = \"Basic " + auth + "\"\n"},
			},
			command: "CARGO_HOME=/opt/nullify-cargo cargo fetch --locked",
		}, nil
	case "gem":
		return dockerPlan{
			mounts:  []dockerMount{{"bundle", "/run/secrets/nullify-bundle", "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://" + cred.id + ":" + cred.token + "@" + cred.host + "/gem/\"\n"}},
			command: "BUNDLE_USER_CONFIG=/run/secrets/nullify-bundle BUNDLE_FROZEN=true bundle cache --no-install",
		}, nil
	default:
		return dockerPlan{}, usageError("use --ecosystem npm, pypi, go, cargo or gem")
	}
}

func (p dockerPlan) fragment() string {
	var s strings.Builder
	s.WriteString("ARG NULLIFY_PACKAGE_POLICY\nRUN")
	for _, m := range p.mounts {
		fmt.Fprintf(&s, " --mount=type=secret,id=nullify-%s,target=%s,required=true", m.name, m.target)
	}
	s.WriteString(" test -n \"$NULLIFY_PACKAGE_POLICY\" && " + p.command + " >/dev/null 2>&1")
	return s.String()
}

func (opts dockerPackageOptions) reviewedInput(dir string, plan dockerPlan) (string, []byte, error) {
	if !filepath.IsLocal(opts.file) || opts.tag == "" || strings.HasPrefix(opts.tag, "-") || strings.ContainsAny(opts.tag, " \t\n\r@") {
		return "", nil, usageError("provide a local Dockerfile and an image --tag without credentials")
	}
	contextDir, err := filepath.Abs(dir)
	if err != nil {
		return "", nil, err
	}
	contextDir, err = filepath.EvalSymlinks(contextDir)
	if err != nil {
		return "", nil, err
	}
	root, err := os.OpenRoot(contextDir)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(opts.file + ".dockerignore"); !errors.Is(err, os.ErrNotExist) {
		return "", nil, usageError("use a context-level .dockerignore. Dockerfile-specific exclusions do not apply to builds from standard input")
	}
	info, err := root.Lstat(opts.file)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, usageError("use a regular Dockerfile inside the context")
	}
	f, err := root.Open(opts.file)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || fmt.Sprintf("%x", sha256.Sum256(data)) != opts.digest {
		return "", nil, usageError("supply the trusted --dockerfile-sha256 for this Dockerfile (at most 1 MiB)")
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Count("\n"+normalized+"\n", "\n"+plan.fragment()+"\n") != 1 || strings.Count(strings.ToLower(normalized), "type=secret") != len(plan.mounts) {
		return "", nil, usageError("insert the exact docker plan fragment once and remove other secret mounts")
	}
	return contextDir, data, nil
}

func (opts dockerPackageOptions) build(ctx context.Context, dir string, out io.Writer) error {
	plan, err := packageDockerPlan(opts.ecosystem, dockerCredential{})
	if err != nil {
		return err
	}
	contextDir, data, err := opts.reviewedInput(dir, plan)
	if err != nil {
		return err
	}
	cred, err := dockerCI(opts.host, managedGateway(), os.Getenv("NULLIFY_PKG_DEVICE_ID"), os.Getenv("NULLIFY_PKG_TOKEN"))
	if err != nil {
		return err
	}
	if bytes.Contains(data, []byte(cred.token)) || bytes.Contains(data, []byte(cred.id)) {
		return usageError("remove CI credentials from the Dockerfile")
	}
	builder, err := dockerExecutable(ctx, contextDir)
	if err != nil {
		return err
	}
	path, err := filepath.EvalSymlinks(builder.path)
	if err != nil || !filepath.IsAbs(path) || insideDockerContext(contextDir, path) || managedGateway() != "" && managed.VerifyPackageExecutable(path) != nil {
		return errors.New("use a trusted Docker executable outside the build context")
	}
	builder.path = path
	revision, err := dockerBuildRevision(ctx, cred, opts.ecosystem, builder.revision)
	if err != nil {
		return err
	}
	plan, err = packageDockerPlan(opts.ecosystem, cred)
	if err != nil {
		return err
	}
	if err := plan.execute(ctx, builder, contextDir, opts.tag, data, revision); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Buildx loaded the image using package policy", revision)
	return err
}

func dockerExecutable(ctx context.Context, dir string) (dockerBuilder, error) {
	if managedSettings.Present() && managedSettings.RequiredGuardrails.ManagedTools {
		manager, err := managedToolManager()
		if err != nil {
			return dockerBuilder{}, err
		}
		path, revision, locked, err := manager.ResolveWithRevision(ctx, "docker", dir)
		if err != nil {
			return dockerBuilder{}, err
		}
		if revision <= 0 {
			return dockerBuilder{}, errManagedPackage
		}
		return dockerBuilder{path: path, revision: revision, locked: locked}, nil
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		return dockerBuilder{}, errors.New("install Docker with the Buildx plugin")
	}
	return dockerBuilder{path: path}, nil
}

func insideDockerContext(dir, file string) bool {
	rel, err := filepath.Rel(dir, file)
	return err == nil && filepath.IsLocal(rel)
}

func (p dockerPlan) execute(ctx context.Context, builder dockerBuilder, dir, tag string, data []byte, revision string) (err error) {
	temp, err := os.MkdirTemp("", "nullify-build-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(temp)) }()
	secrets, err := filepath.EvalSymlinks(temp)
	if err != nil || !filepath.IsAbs(secrets) || insideDockerContext(dir, secrets) || strings.ContainsAny(secrets, ",\"\r\n") {
		return errors.New("use a protected temporary directory outside the build context")
	}

	args := []string{"buildx", "build", "--load", "--no-cache", "--file", "-", "--tag", tag, "--build-arg", "NULLIFY_PACKAGE_POLICY=" + revision}
	for _, m := range p.mounts {
		name := filepath.Join(secrets, m.name)
		if err := os.WriteFile(name, []byte(m.config), 0600); err != nil {
			return err
		}
		args = append(args, "--secret", "type=file,id=nullify-"+m.name+",src="+name)
	}
	cmd := exec.CommandContext(ctx, builder.path, append(args, dir)...)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env, err = builder.environment(secrets, dir)
	if err != nil {
		return err
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return withExitCode(exit.ExitCode(), errors.New("the Buildx command failed. Check gateway decisions, the builder and the reviewed dependency step"))
		}
		return errors.New("could not start Docker Buildx")
	}
	return nil
}

func (b dockerBuilder) environment(temp, dir string) ([]string, error) {
	env := []string{}
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA", "XDG_RUNTIME_DIR", "TMPDIR", "TMP", "TEMP":
			env = append(env, entry)
		case "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "SSH_AUTH_SOCK":
			if value == "" || b.locked && strings.EqualFold(key, "SSH_AUTH_SOCK") {
				continue
			}
			if b.locked {
				return nil, errors.New("locked Docker builds require the default builder without user Docker settings")
			}
			if strings.EqualFold(key, "DOCKER_HOST") && strings.HasPrefix(value, "tcp://") && os.Getenv("DOCKER_TLS_VERIFY") == "" {
				return nil, errors.New("a remote Docker daemon requires verified TLS")
			}
			env = append(env, entry)
		}
	}
	if !b.locked {
		config := os.Getenv("DOCKER_CONFIG")
		if config == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			config = filepath.Join(home, ".docker")
		}
		if real, err := filepath.EvalSymlinks(config); err == nil {
			config = real
		}
		if !filepath.IsAbs(config) || insideDockerContext(dir, config) {
			return nil, errors.New("keep Docker configuration outside the build context")
		}
		return env, nil
	}
	config := filepath.Join(temp, "docker")
	if err := os.Mkdir(config, 0700); err != nil {
		return nil, err
	}
	env = append(env, "DOCKER_CONFIG="+config)
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	me, err := os.Stat(self)
	if err != nil {
		return nil, err
	}
	return lockedToolEnv(env, me, "docker")
}

var dockerHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
var dockerIDPattern = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
var dockerTokenPattern = regexp.MustCompile(`^npfc_[a-zA-Z0-9_-]{43}$`)

func dockerCI(host, pin, id, token string) (dockerCredential, error) {
	if pin != "" {
		if host != "" && pin != host {
			return dockerCredential{}, usageError("gateway differs from machine policy")
		}
		host = pin
	}
	if len(host) > 253 || !dockerHostPattern.MatchString(host) || !dockerIDPattern.MatchString(id) || !dockerTokenPattern.MatchString(token) {
		return dockerCredential{}, usageError("set the exact --gateway hostname and valid NULLIFY_PKG_DEVICE_ID and NULLIFY_PKG_TOKEN CI secrets")
	}
	return dockerCredential{host: host, id: id, token: token}, nil
}
