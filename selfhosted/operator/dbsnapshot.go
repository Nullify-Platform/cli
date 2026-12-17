package operator

import (
	"fmt"
	"regexp"
)

// rdsHost matches the endpoint of an Aurora cluster or an RDS instance: its
// name, the cluster marker and the region.
var rdsHost = regexp.MustCompile(`^([a-z0-9-]+)\.(cluster-)?[a-z0-9]+\.([a-z0-9-]+)\.rds\.amazonaws\.com(?:\.cn)?$`)

// snapshotStep tells how to take a snapshot of the database server host with
// the tools of its provider.
func snapshotStep(host string) string {
	match := rdsHost.FindStringSubmatch(host)
	if match == nil {
		return "Take a snapshot of the database server with the tools of your provider first"
	}
	name, region := match[1], match[3]
	kind, waiter := "instance", "db-snapshot-available"
	snapshot := "create-db-snapshot --db-snapshot-identifier"
	wait := "--db-snapshot-identifier"
	if match[2] != "" {
		kind, waiter = "cluster", "db-cluster-snapshot-available"
		snapshot, wait = "create-db-cluster-snapshot --db-cluster-snapshot-identifier", "--db-cluster-snapshot-identifier"
	}
	id := name + "-before-upgrade"
	return fmt.Sprintf("Take a snapshot first: aws rds %s %s --db-%s-identifier %s --region %s, then wait for it: aws rds wait %s %s %s --region %s",
		snapshot, id, kind, name, region, waiter, wait, id, region)
}
