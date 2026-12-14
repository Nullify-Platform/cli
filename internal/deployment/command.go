// Package deployment adds the commands that install and operate a self-hosted
// Nullify release on Kubernetes.
package deployment

import (
	"github.com/nullify-platform/cli/selfhosted/operator"
	"github.com/spf13/cobra"
)

// NewCommand returns `nullify selfhosted`, also named `nullify k8s` and
// `nullify self-hosted`. The licence check, the usage export and the object
// store probe run in the cluster, with the api image of the installed release.
func NewCommand() *cobra.Command {
	return operator.New(operator.Options{
		Use:     "selfhosted",
		Aliases: []string{"k8s", "self-hosted"},
	})
}
