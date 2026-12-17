package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSnapshotStep(t *testing.T) {
	for _, tt := range []struct{ name, host, want string }{
		{"aurora", "acme.cluster-c1a2b3.eu-west-1.rds.amazonaws.com",
			"Take a snapshot first: aws rds create-db-cluster-snapshot --db-cluster-snapshot-identifier acme-before-upgrade --db-cluster-identifier acme --region eu-west-1, " +
				"then wait for it: aws rds wait db-cluster-snapshot-available --db-cluster-snapshot-identifier acme-before-upgrade --region eu-west-1"},
		{"rds", "acme.c1a2b3.cn-north-1.rds.amazonaws.com.cn",
			"Take a snapshot first: aws rds create-db-snapshot --db-snapshot-identifier acme-before-upgrade --db-instance-identifier acme --region cn-north-1, " +
				"then wait for it: aws rds wait db-snapshot-available --db-snapshot-identifier acme-before-upgrade --region cn-north-1"},
		{"another server", "db.acme.example", "Take a snapshot of the database server with the tools of your provider first"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, snapshotStep(tt.host))
		})
	}
}
