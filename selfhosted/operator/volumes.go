package operator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const volumesCheck = "storage class"

// claimSpec is the part of a volume claim that decides who makes the volume.
type claimSpec struct {
	StorageClassName *string  `yaml:"storageClassName"`
	AccessModes      []string `yaml:"accessModes"`
	VolumeName       string   `yaml:"volumeName"`
}

type claimTemplate struct {
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec claimSpec `yaml:"spec"`
}

type claimPodTemplate struct {
	Spec struct {
		Volumes []struct {
			Name      string `yaml:"name"`
			Ephemeral *struct {
				VolumeClaimTemplate claimTemplate `yaml:"volumeClaimTemplate"`
			} `yaml:"ephemeral"`
		} `yaml:"volumes"`
	} `yaml:"spec"`
}

type cnpgStorage struct {
	StorageClass string `yaml:"storageClass"`
}

// claimObject is a rendered object with every field that can ask for a
// volume: a claim, the templates of a StatefulSet, the ephemeral volumes of
// a Pod template, and the storage of a CloudNativePG cluster.
type claimObject struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string            `yaml:"name"`
		Namespace string            `yaml:"namespace"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		claimSpec            `yaml:",inline"`
		VolumeClaimTemplates []claimTemplate  `yaml:"volumeClaimTemplates"`
		Template             claimPodTemplate `yaml:"template"`
		JobTemplate          struct {
			Spec struct {
				Template claimPodTemplate `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
		Storage    yaml.Node    `yaml:"storage"`
		WALStorage *cnpgStorage `yaml:"walStorage"`
	} `yaml:"spec"`
}

// releaseVolume is a volume that the rendered release asks for.
type releaseVolume struct {
	// owner is the object that asks, as Kind name, and volume its name there.
	owner, volume string
	component     string
	namespace     string
	// class is the StorageClass that it names. Empty is the default of the
	// cluster.
	class  string
	shared bool
	// claimName is the name of the claim of the volume. It ends with a hyphen
	// when Kubernetes adds the number of the Pod.
	claimName string
	noClass   bool
}

func (v releaseVolume) String() string { return v.owner + " volume " + v.volume }

// classValue is the chart value that sets the StorageClass of the volume.
func (v releaseVolume) classValue() string {
	switch v.component {
	case "minio":
		return "objectStore.internal.storageClassName"
	case "loki", "tempo", "prometheus":
		return "advanced.observability.bundled.storageClassName"
	}
	return storageClassValue
}

// volumes returns each volume that the object asks for.
func (o claimObject) volumes(namespace string) ([]releaseVolume, error) {
	base := releaseVolume{owner: o.Kind + " " + o.Metadata.Name, component: o.Metadata.Labels["app.kubernetes.io/component"], namespace: firstNonEmpty(o.Metadata.Namespace, namespace)}
	volume := func(name, claim string, spec claimSpec) releaseVolume {
		v := base
		v.volume, v.claimName = name, claim
		if spec.StorageClassName != nil {
			v.class = *spec.StorageClassName
			v.noClass = *spec.StorageClassName == ""
		}
		v.shared = slices.Contains(spec.AccessModes, "ReadWriteMany") || slices.Contains(spec.AccessModes, "ReadOnlyMany")
		return v
	}

	var volumes []releaseVolume
	switch {
	case o.Kind == "PersistentVolumeClaim" && o.Spec.VolumeName == "":
		volumes = append(volumes, volume(o.Metadata.Name, o.Metadata.Name, o.Spec.claimSpec))
	case o.Kind == "Cluster" && strings.HasPrefix(o.APIVersion, "postgresql.cnpg.io/"):
		var storage cnpgStorage
		if err := o.Spec.Storage.Decode(&storage); err != nil {
			return nil, fmt.Errorf("decode the storage of Cluster %s: %w", o.Metadata.Name, err)
		}
		var dataSpec claimSpec
		if storage.StorageClass != "" {
			dataSpec.StorageClassName = &storage.StorageClass
		}
		volumes = append(volumes, volume("data", o.Metadata.Name+"-", dataSpec))
		if o.Spec.WALStorage != nil {
			var walSpec claimSpec
			if o.Spec.WALStorage.StorageClass != "" {
				walSpec.StorageClassName = &o.Spec.WALStorage.StorageClass
			}
			volumes = append(volumes, volume("wal", o.Metadata.Name+"-", walSpec))
		}
	}
	for _, template := range o.Spec.VolumeClaimTemplates {
		volumes = append(volumes, volume(template.Metadata.Name, template.Metadata.Name+"-"+o.Metadata.Name+"-", template.Spec))
	}
	for _, pod := range []claimPodTemplate{o.Spec.Template, o.Spec.JobTemplate.Spec.Template} {
		for _, v := range pod.Spec.Volumes {
			if v.Ephemeral != nil {
				volumes = append(volumes, volume(v.Name, o.Metadata.Name+"-", v.Ephemeral.VolumeClaimTemplate.Spec))
			}
		}
	}
	return volumes, nil
}

// releaseVolumes returns every volume that a rendered manifest asks for.
func releaseVolumes(manifest, namespace string) ([]releaseVolume, error) {
	var volumes []releaseVolume
	documents, err := decodeManifest[yaml.Node](manifest)
	if err != nil {
		return nil, err
	}
	for i := range documents {
		document := &documents[i]
		var kind struct {
			Kind string `yaml:"kind"`
		}
		if err := document.Decode(&kind); err != nil || !slices.Contains(volumeKinds, kind.Kind) {
			continue
		}
		var object claimObject
		if err := document.Decode(&object); err != nil {
			return nil, fmt.Errorf("decode the rendered %s: %w", kind.Kind, err)
		}
		found, err := object.volumes(namespace)
		if err != nil {
			return nil, err
		}
		volumes = append(volumes, found...)
	}
	return volumes, nil
}

// volumeKinds are the kinds of the objects that can ask for a volume.
var volumeKinds = []string{"PersistentVolumeClaim", "StatefulSet", "Deployment", "DaemonSet", "Job", "CronJob", "Cluster"}

type storageClass struct {
	Metadata struct {
		Name        string            `json:"name"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Provisioner       string `json:"provisioner"`
	AllowedTopologies []struct {
		MatchLabelExpressions []struct {
			Key    string   `json:"key"`
			Values []string `json:"values"`
		} `json:"matchLabelExpressions"`
	} `json:"allowedTopologies"`
}

func (c storageClass) isDefault() bool {
	return c.Metadata.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
		c.Metadata.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true"
}

// blockDrivers are the CSI drivers of cloud disks, with the older name of the
// provisioner that Kubernetes sends to the driver. Each driver registers a
// CSIDriver object, and a disk of it attaches to one node only.
var blockDrivers = []struct{ driver, provisioner string }{
	{"ebs.csi.aws.com", "kubernetes.io/aws-ebs"},
	{"pd.csi.storage.gke.io", "kubernetes.io/gce-pd"},
	{"disk.csi.azure.com", "kubernetes.io/azure-disk"},
}

func (c storageClass) blockDriver() string {
	for _, b := range blockDrivers {
		if c.Provisioner == b.driver || c.Provisioner == b.provisioner {
			return b.driver
		}
	}
	return ""
}

// volumeCluster is what the cluster says about the volumes that it makes.
type volumeCluster struct {
	classes []storageClass
	drivers map[string]bool
	nodes   []map[string]string
	claims  []clusterClaim
}

type clusterClaim struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// claimsOf returns the claims of the volume in the cluster.
func (c volumeCluster) claimsOf(v releaseVolume) []clusterClaim {
	var claims []clusterClaim
	for _, claim := range c.claims {
		numbered := strings.HasSuffix(v.claimName, "-") && strings.HasPrefix(claim.Metadata.Name, v.claimName)
		if claim.Metadata.Namespace == v.namespace && (claim.Metadata.Name == v.claimName || numbered) {
			claims = append(claims, claim)
		}
	}
	return claims
}

func (c volumeCluster) classNames() string {
	var names []string
	for _, class := range c.classes {
		names = append(names, class.Metadata.Name)
	}
	return strings.Join(names, ", ")
}

// class returns the StorageClass that makes the volume. It returns the cause
// when there is none.
func (c volumeCluster) class(v releaseVolume) (storageClass, string) {
	if v.noClass {
		return storageClass{}, "storageClassName is explicitly empty (\"\"), which disables dynamic provisioning and waits for a pre-bound PersistentVolume"
	}
	if v.class != "" {
		i := slices.IndexFunc(c.classes, func(s storageClass) bool { return s.Metadata.Name == v.class })
		if i < 0 {
			return storageClass{}, "StorageClass " + v.class + " does not exist"
		}
		return c.classes[i], ""
	}
	var defaults []storageClass
	for _, class := range c.classes {
		if class.isDefault() {
			defaults = append(defaults, class)
		}
	}
	switch len(defaults) {
	case 0:
		return storageClass{}, "the values name no StorageClass, and the cluster has no default one"
	case 1:
		return defaults[0], ""
	}
	return storageClass{}, fmt.Sprintf("the values name no StorageClass, and the cluster has %d default ones (%s, %s)", len(defaults), defaults[0].Metadata.Name, defaults[1].Metadata.Name)
}

// problem returns why the cluster does not make the volume with class, or
// "".
func (c volumeCluster) problem(v releaseVolume, class storageClass) string {
	driver := class.blockDriver()
	switch {
	case class.Provisioner == "kubernetes.io/no-provisioner":
		return "StorageClass " + class.Metadata.Name + " makes no volumes (provisioner " + class.Provisioner + ")"
	case driver != "" && !c.drivers[driver]:
		return "StorageClass " + class.Metadata.Name + " needs the CSI driver " + driver + ", and the cluster does not have it"
	case driver != "" && v.shared:
		return "the volume is shared between nodes, and StorageClass " + class.Metadata.Name + " makes disks for one node"
	case !class.fits(c.nodes):
		return "StorageClass " + class.Metadata.Name + " makes volumes only in zones where the cluster has no node (allowedTopologies)"
	}
	return ""
}

// fits reports whether a node is in the topology that the class allows.
func (c storageClass) fits(nodes []map[string]string) bool {
	if len(c.AllowedTopologies) == 0 {
		return true
	}
	return slices.ContainsFunc(nodes, func(labels map[string]string) bool {
		for _, term := range c.AllowedTopologies {
			fits := true
			for _, e := range term.MatchLabelExpressions {
				fits = fits && slices.Contains(e.Values, labels[e.Key])
			}
			if fits {
				return true
			}
		}
		return false
	})
}

func readVolumeCluster(ctx context.Context, k *kube) (volumeCluster, error) {
	var c volumeCluster
	var classes struct {
		Items []storageClass `json:"items"`
	}
	if err := k.getAny(ctx, &classes, "storageclasses"); err != nil {
		return c, fmt.Errorf("list the StorageClasses: %w", err)
	}
	c.classes = classes.Items

	var drivers struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getAny(ctx, &drivers, "csidrivers"); err != nil {
		return c, fmt.Errorf("list the CSI drivers: %w", err)
	}
	c.drivers = map[string]bool{}
	for _, driver := range drivers.Items {
		c.drivers[driver.Metadata.Name] = true
	}

	if slices.ContainsFunc(c.classes, func(s storageClass) bool { return len(s.AllowedTopologies) > 0 }) {
		var nodes nodeList
		if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
			return c, fmt.Errorf("list the nodes: %w", err)
		}
		for _, node := range nodes.Items {
			c.nodes = append(c.nodes, node.Metadata.Labels)
		}
	}
	return c, nil
}

// readClaims adds the claims in the namespaces of volumes to c.
func (c *volumeCluster) readClaims(ctx context.Context, k *kube, volumes []releaseVolume) error {
	var namespaces []string
	for _, v := range volumes {
		if slices.Contains(namespaces, v.namespace) {
			continue
		}
		namespaces = append(namespaces, v.namespace)
		var claims struct {
			Items []clusterClaim `json:"items"`
		}
		if err := k.in(v.namespace).getJSON(ctx, &claims, "persistentvolumeclaims"); err != nil {
			return fmt.Errorf("list the volume claims of namespace %s: %w", v.namespace, err)
		}
		c.claims = append(c.claims, claims.Items...)
	}
	return nil
}

// volumeFault is a cause that keeps volumes from being made, with its fix.
type volumeFault struct {
	cause, fix string
	volumes    []string
}

// checkStorage checks that the cluster makes each volume that the rendered
// release asks for: its StorageClass exists, or the cluster has one default,
// and the class can make the volume. A volume that a claim already holds
// passes. It reads the cluster and makes nothing, so it says what it does not
// prove.
func checkStorage(ctx context.Context, k *kube, values *chartValues, r *report) {
	manifest := values.manifest
	if manifest == "" {
		out, err := helmManifest(ctx, k)
		if errors.Is(err, errNoHelmRecord) {
			r.notChecked(volumesCheck, errNoHelmRecord.Error(), "")
			return
		}
		if err != nil {
			r.fail(volumesCheck, err.Error())
			return
		}
		manifest = string(out)
	}
	volumes, err := releaseVolumes(manifest+"\n---\n"+values.hooks, k.namespace)
	if err != nil {
		r.fail(volumesCheck, err.Error())
		return
	}
	if len(volumes) == 0 {
		return
	}
	cluster, err := readVolumeCluster(ctx, k)
	if err != nil {
		r.add(clusterReadResult(volumesCheck, err))
		return
	}
	if err := cluster.readClaims(ctx, k, volumes); err != nil {
		r.fail(volumesCheck, err.Error())
		return
	}

	var faults []volumeFault
	var proved, unproved []string
	for _, v := range volumes {
		if slices.ContainsFunc(cluster.claimsOf(v), func(c clusterClaim) bool { return c.Status.Phase == "Bound" }) {
			continue
		}
		class, cause := cluster.class(v)
		if cause == "" {
			cause = cluster.problem(v, class)
		}
		if cause != "" {
			faults = addFault(faults, cause, v.fix(values, k.catalog(), cluster), v.String())
			continue
		}
		if text := "StorageClass " + class.Metadata.Name + " (" + class.Provisioner + ")"; !slices.Contains(proved, text) {
			proved = append(proved, text)
			if class.blockDriver() == "" && !cluster.drivers[class.Provisioner] {
				unproved = append(unproved, "that the provisioner "+class.Provisioner+" runs")
			}
		}
	}
	for _, fault := range faults {
		r.add(checkResult{check: volumesCheck, status: statusFail, detail: strings.Join(fault.volumes, ", ") + ": " + fault.cause, fix: fault.fix})
	}
	if len(faults) > 0 {
		return
	}
	if len(proved) == 0 {
		r.pass(volumesCheck, fmt.Sprintf("the claims of %d volumes are bound", len(volumes)))
		return
	}
	unproved = append(unproved, "that the cloud permissions and the quota let it make a volume")
	r.pass(volumesCheck, fmt.Sprintf("%d volumes use %s. Not proved: %s", len(volumes), strings.Join(proved, ", "), strings.Join(unproved, "; ")))
}

// checkInstallStorage runs the StorageClass check before helmWait so a missing
// StorageClass or missing default StorageClass fails fast instead of waiting on
// unbound PVCs.
func checkInstallStorage(ctx context.Context, k *kube, values *chartValues) error {
	if values == nil || values.manifest == "" {
		return nil
	}
	rep := &report{table: true}
	checkStorage(ctx, k, values, rep)
	var problems []string
	for _, res := range rep.results {
		if res.status == statusFail {
			msg := res.detail
			if res.fix != "" {
				msg += " (" + res.fix + ")"
			}
			problems = append(problems, msg)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: pre-install storage check failed before helm install: %s", ErrChecksFailed, strings.Join(problems, "; "))
	}
	return nil
}

func addFault(faults []volumeFault, cause, fix, volume string) []volumeFault {
	for i := range faults {
		if faults[i].cause == cause && faults[i].fix == fix {
			faults[i].volumes = append(faults[i].volumes, volume)
			return faults
		}
	}
	return append(faults, volumeFault{cause: cause, fix: fix, volumes: []string{volume}})
}

// fix names the value that gives the volume a class of the cluster.
func (v releaseVolume) fix(values *chartValues, catalog *Catalog, c volumeCluster) string {
	how := setupOf(values.Platform).storageSetup
	if v.class != "" && v.class == catalog.Platforms[values.Platform].Storage && values.Advanced.StorageClassName == "" && how != "" {
		return how
	}
	usable := func(name string) bool {
		class, cause := c.class(releaseVolume{class: name})
		return name != "" && cause == "" && c.problem(v, class) == ""
	}
	if class := values.storageClass(catalog); usable(class) {
		return "set " + v.classValue() + "=" + class
	}
	for _, class := range c.classes {
		if usable(class.Metadata.Name) {
			return "set " + v.classValue() + "=" + class.Metadata.Name + ", or to another StorageClass of the cluster (" + c.classNames() + ")"
		}
	}
	return "make a StorageClass whose driver runs in the cluster, then set " + v.classValue() + " to its name"
}

// checkVolumeTemplates checks that the release can take the StorageClass
// that the values give an installed volume: Kubernetes refuses that change
// on a StatefulSet. The fix is the commands that a person runs, with the
// data that they delete.
func checkVolumeTemplates(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "installed volumes"
	planned, err := renderedStatefulSets(values.manifest)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	installed, err := installedStatefulSets(ctx, k)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	changes := storageClassChanges(installed, planned)
	if len(changes) == 0 {
		return
	}
	fix, err := volumeCommands(ctx, k, changes)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	r.add(checkResult{check: check, status: statusFail, detail: "Kubernetes does not change the StorageClass of a StatefulSet: " + joinChanges(changes), fix: fix})
}

// volumeCommands returns the commands that remove the StatefulSets and the
// claims of the changes, so that the next install makes them again, and says
// which data they delete.
func volumeCommands(ctx context.Context, k *kube, changes []storageClassChange) (string, error) {
	var claims struct {
		Items []clusterClaim `json:"items"`
	}
	if err := k.getJSON(ctx, &claims, "persistentvolumeclaims"); err != nil {
		return "", fmt.Errorf("list the volume claims of namespace %s: %w", k.namespace, err)
	}
	var sets, names, bound []string
	for _, change := range changes {
		if !slices.Contains(sets, change.statefulSet) {
			sets = append(sets, change.statefulSet)
		}
		for _, claim := range claims.Items {
			ordinal, ours := strings.CutPrefix(claim.Metadata.Name, change.template+"-"+change.statefulSet+"-")
			if _, err := strconv.ParseUint(ordinal, 10, 32); !ours || err != nil {
				continue
			}
			names = append(names, claim.Metadata.Name)
			if claim.Status.Phase != "Pending" {
				bound = append(bound, claim.Metadata.Name)
			}
		}
	}

	commands := k.kubectlHint("delete statefulset " + strings.Join(sets, " "))
	if len(names) > 0 {
		commands += " && " + k.kubectlHint("delete pvc "+strings.Join(names, " "))
	}
	if len(bound) == 0 {
		return "run " + commands + ", then the same command again. No claim has a volume yet, so this deletes no data", nil
	}
	return "keep the installed class in the values. To change it, take a backup first, then run " + commands +
		": this DELETES ALL DATA in the volumes of " + strings.Join(bound, ", "), nil
}
