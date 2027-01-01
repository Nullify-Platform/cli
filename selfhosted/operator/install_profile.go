package operator

import (
	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/region"
)

// ConnectivityMode identifies whether an install reaches Nullify cloud services.
type ConnectivityMode string

const (
	// ConnectivityConnected installs reach Nullify services for licence sync, usage reports and releases.
	ConnectivityConnected ConnectivityMode = profile.Connected
	// ConnectivityAirgapped installs never reach Nullify services and use offline bundles.
	ConnectivityAirgapped ConnectivityMode = profile.Airgapped
)

// AISource identifies where a licence directs AI model traffic.
type AISource string

const (
	// AISourceNullifyGateway routes AI requests through the Nullify AI gateway.
	AISourceNullifyGateway AISource = "nullify-gateway"
	// AISourceBYOK uses the AI providers or AI gateway of the customer.
	AISourceBYOK AISource = "byok"
)

// AIMode identifies the chart ai.mode value of an install.
type AIMode string

const (
	// AIModeBYO uses the AI providers of the customer.
	AIModeBYO AIMode = "byo"
	// AIModeCustomerGateway allows only the AI gateways of the customer.
	AIModeCustomerGateway AIMode = "customerGateway"
	// AIModeNullifyGateway routes AI requests through the Nullify AI gateway.
	AIModeNullifyGateway AIMode = "nullifyGateway"
)

// BillingMode identifies the chart billing.mode value of an install.
type BillingMode string

const (
	// BillingModeLocal meters usage locally and reports summaries to Nullify.
	BillingModeLocal BillingMode = "local"
	// BillingModeRemote meters usage through the Nullify billing service.
	BillingModeRemote BillingMode = "remote"
	// BillingModeOffline meters usage locally without network calls to Nullify.
	BillingModeOffline BillingMode = "offline"
)

// DeploymentMode classifies the deployment topology of a self-hosted install.
type DeploymentMode string

const (
	// DeploymentModeUnknown is an unconfigured or partial profile whose deployment mode is not known.
	DeploymentModeUnknown DeploymentMode = ""
	// DeploymentModeConnectedGateway is a connected install that uses the Nullify AI gateway.
	DeploymentModeConnectedGateway DeploymentMode = "connected_gateway"
	// DeploymentModeConnectedBYOK is a connected install that uses customer AI keys or a customer gateway.
	DeploymentModeConnectedBYOK DeploymentMode = "connected_byok"
	// DeploymentModeAirgapped is an air-gapped install that uses offline bundles and customer AI.
	DeploymentModeAirgapped DeploymentMode = "airgapped"
)

// ReleaseSource identifies where signed releases and chart archives come from.
type ReleaseSource string

const (
	// ReleaseSourceDistribution fetches signed releases from the Nullify distribution service.
	ReleaseSourceDistribution ReleaseSource = "distribution"
	// ReleaseSourceOfflineBundle reads signed releases from imported offline bundles in the local cache.
	ReleaseSourceOfflineBundle ReleaseSource = "offline_bundle"
)

const (
	aiSourceGateway       = string(AISourceNullifyGateway)
	aiSourceBYOK          = string(AISourceBYOK)
	aiModeGateway         = string(AIModeNullifyGateway)
	aiModeCustomerGateway = string(AIModeCustomerGateway)
)

// InstallProfile is the resolved deployment profile of a self-hosted install:
// its connectivity, AI source and mode, billing mode, region and distribution
// service address.
type InstallProfile struct {
	Connectivity    ConnectivityMode
	AISource        AISource
	AIMode          AIMode
	BillingMode     BillingMode
	Region          string
	DistributionURL string
	// ProfileAirgapped is true when the saved CLI install profile is air-gapped.
	// Unlike an air-gapped licence used on a connected machine, an air-gapped
	// CLI profile never calls Nullify, even to download offline bundles.
	ProfileAirgapped bool
}

// InstallProfileFromLicense derives an InstallProfile from decoded licence claims.
func InstallProfileFromLicense(claims LicenseClaims) InstallProfile {
	connectivity := ConnectivityMode(claims.ConnectivityValue())
	aiSource := AISource(claims.AISourceValue())

	var aiMode AIMode
	switch {
	case aiSource == AISourceNullifyGateway:
		aiMode = AIModeNullifyGateway
	case len(claims.AIModes) == 1:
		mode := AIMode(claims.AIModes[0])
		if aiSource == "" || aiSource == AISourceBYOK && (mode == AIModeBYO || mode == AIModeCustomerGateway) {
			aiMode = mode
		}
	}

	var billingMode BillingMode
	switch {
	case connectivity == ConnectivityAirgapped:
		billingMode = BillingModeOffline
	case len(claims.BillingModes) == 1:
		billingMode = BillingMode(claims.BillingModes[0])
	case len(claims.BillingModes) == 0 && aiSource == AISourceNullifyGateway && len(claims.LocalCredits) == 0:
		billingMode = BillingModeRemote
	}

	if connectivity == "" && billingMode == BillingModeOffline {
		connectivity = ConnectivityAirgapped
	}

	return InstallProfile{
		Connectivity: connectivity,
		AISource:     aiSource,
		AIMode:       aiMode,
		BillingMode:  billingMode,
		Region:       claims.RegionValue(),
	}
}

// InstallProfileFrom combines a saved CLI install profile, an explicit
// distribution URL override and optional licence claims into one InstallProfile.
func InstallProfileFrom(saved profile.Install, hasSaved bool, distURL string, claims *LicenseClaims) InstallProfile {
	var p InstallProfile
	if claims != nil {
		p = InstallProfileFromLicense(*claims)
	}

	if hasSaved {
		if saved.Airgapped() {
			p.ProfileAirgapped = true
			p.Connectivity = ConnectivityAirgapped
		} else if !p.IsAirgapped() && p.Connectivity == "" && saved.Connectivity != "" {
			p.Connectivity = ConnectivityMode(saved.Connectivity)
		}
		if p.Region == "" {
			p.Region = saved.Region
		}
		p.DistributionURL = saved.DistURL
	}

	if distURL != "" {
		p.DistributionURL = distURL
	}
	if p.DistributionURL == "" && p.Region != "" {
		if r, err := region.Parse(p.Region); err == nil {
			if endpoints, ok := region.Lookup(r); ok {
				p.DistributionURL = endpoints.DistributionURL
			}
		}
	}
	return p
}

// InstallProfileFromState derives an InstallProfile from GET /admin/install state.
func InstallProfileFromState(state *InstallState) InstallProfile {
	if state == nil {
		return InstallProfile{}
	}

	p := InstallProfile{
		Connectivity: ConnectivityMode(state.License.Connectivity),
		AISource:     AISource(state.License.AISource),
		AIMode:       AIMode(state.Modes.AI),
		BillingMode:  BillingMode(state.Modes.Billing),
		Region:       state.License.Region,
	}
	if p.Connectivity == "" {
		switch p.BillingMode {
		case BillingModeOffline:
			p.Connectivity = ConnectivityAirgapped
		case BillingModeLocal, BillingModeRemote:
			p.Connectivity = ConnectivityConnected
		}
	}
	if p.AISource == "" {
		switch p.AIMode {
		case AIModeNullifyGateway:
			p.AISource = AISourceNullifyGateway
		case AIModeBYO, AIModeCustomerGateway:
			p.AISource = AISourceBYOK
		}
	}
	return p
}

func installProfileFromFacts(facts chartFacts) InstallProfile {
	billingMode := BillingMode(facts.BillingMode)
	aiMode := AIMode(facts.AIMode)

	var connectivity ConnectivityMode
	switch billingMode {
	case BillingModeOffline:
		connectivity = ConnectivityAirgapped
	case BillingModeLocal, BillingModeRemote:
		connectivity = ConnectivityConnected
	}

	var aiSource AISource
	switch aiMode {
	case AIModeNullifyGateway:
		aiSource = AISourceNullifyGateway
	case AIModeBYO, AIModeCustomerGateway:
		aiSource = AISourceBYOK
	}

	return InstallProfile{
		Connectivity: connectivity,
		AISource:     aiSource,
		AIMode:       aiMode,
		BillingMode:  billingMode,
	}
}

// InstallProfile returns the deployment profile derived from the chart facts
// and air-gapped setting.
func (v *chartValues) InstallProfile() InstallProfile {
	if v == nil {
		return InstallProfile{}
	}
	p := installProfileFromFacts(v.facts)
	if v.Advanced.AirGapped {
		p.Connectivity = ConnectivityAirgapped
	}
	return p
}

// IsAirgapped reports whether the install runs offline without calls to Nullify.
func (p InstallProfile) IsAirgapped() bool {
	return p.ProfileAirgapped || p.Connectivity == ConnectivityAirgapped || p.BillingMode == BillingModeOffline
}

// EffectiveConnectivity returns the connectivity mode, or ConnectivityConnected
// when the profile leaves connectivity unset.
func (p InstallProfile) EffectiveConnectivity() ConnectivityMode {
	if p.IsAirgapped() {
		return ConnectivityAirgapped
	}
	if p.Connectivity != "" {
		return p.Connectivity
	}
	return ConnectivityConnected
}

// CanCallDistribution reports whether normal install commands may call the
// Nullify distribution service.
func (p InstallProfile) CanCallDistribution() bool {
	return !p.IsAirgapped()
}

// CanDownloadOfflineArtifacts reports whether connected download commands such
// as release download and vulndata download may call the Nullify distribution
// service. A saved air-gapped CLI profile refuses even these commands.
func (p InstallProfile) CanDownloadOfflineArtifacts() bool {
	return !p.ProfileAirgapped
}

// UsesNullifyGateway reports whether AI requests route through the Nullify AI gateway.
func (p InstallProfile) UsesNullifyGateway() bool {
	return p.AISource == AISourceNullifyGateway || p.AIMode == AIModeNullifyGateway
}

// UsesCustomerGateway reports whether the profile restricts AI to a customer gateway.
func (p InstallProfile) UsesCustomerGateway() bool {
	return p.AIMode == AIModeCustomerGateway
}

// AllowsBYOKProviders reports whether the install may configure customer AI providers.
func (p InstallProfile) AllowsBYOKProviders() bool {
	return !p.UsesNullifyGateway()
}

// UsesCloudBilling reports whether billing uses local or remote reporting to Nullify.
func (p InstallProfile) UsesCloudBilling() bool {
	return p.BillingMode == BillingModeLocal || p.BillingMode == BillingModeRemote
}

// ReleaseSource returns where signed releases and chart archives come from.
func (p InstallProfile) ReleaseSource() ReleaseSource {
	if p.IsAirgapped() {
		return ReleaseSourceOfflineBundle
	}
	return ReleaseSourceDistribution
}

// DeploymentMode returns the deployment topology derived from connectivity,
// billing and AI settings, or DeploymentModeUnknown for partial states.
func (p InstallProfile) DeploymentMode() DeploymentMode {
	if p.IsAirgapped() {
		return DeploymentModeAirgapped
	}
	if p.UsesNullifyGateway() {
		return DeploymentModeConnectedGateway
	}
	if p.AISource == AISourceBYOK || p.AIMode == AIModeBYO || p.AIMode == AIModeCustomerGateway {
		return DeploymentModeConnectedBYOK
	}
	return DeploymentModeUnknown
}

func (s *settings) installProfile() InstallProfile {
	var claims *LicenseClaims
	if s.installLicense != nil {
		claims = &s.installLicense.claims
	} else if s.g.license != "" {
		if lic, err := s.localLicense(); err == nil {
			claims = &lic.claims
		}
	}
	return s.installProfileWith(claims)
}

func (s *settings) installProfileFor(claims LicenseClaims) InstallProfile {
	return s.installProfileWith(&claims)
}

func (s *settings) installProfileWith(claims *LicenseClaims) InstallProfile {
	return InstallProfileFrom(s.g.profile, s.g.hasProfile, s.g.distURL, claims)
}
