package operator

import (
	"context"
	"testing"
)

func TestCheckRegistrySkipsYourChart(t *testing.T) {
	for _, version := range []string{"", "1.0.0"} {
		c := &setupCheck{s: &settings{chart: "nullify-1.0.0.tgz"}, values: &chartValues{chartVersion: version}, lic: &installLicenseFile{}}
		r := &report{table: true}
		c.checkRegistry(context.Background(), r)
		if len(r.results) != 1 || r.results[0].status != statusSkip || r.failed != 0 {
			t.Fatalf("chart version %q: results %+v, want one SKIP row", version, r.results)
		}
	}
}
