package operator

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/region"
)

type profileExpectations struct {
	profile             InstallProfile
	airgapped           bool
	effectiveConn       ConnectivityMode
	canCallDistribution bool
	canDownloadOffline  bool
	usesNullifyGateway  bool
	usesCustomerGateway bool
	allowsBYOKProviders bool
	usesCloudBilling    bool
	releaseSource       ReleaseSource
	deploymentMode      DeploymentMode
}

func observeInstallProfile(p InstallProfile) profileExpectations {
	return profileExpectations{
		profile:             p,
		airgapped:           p.IsAirgapped(),
		effectiveConn:       p.EffectiveConnectivity(),
		canCallDistribution: p.CanCallDistribution(),
		canDownloadOffline:  p.CanDownloadOfflineArtifacts(),
		usesNullifyGateway:  p.UsesNullifyGateway(),
		usesCustomerGateway: p.UsesCustomerGateway(),
		allowsBYOKProviders: p.AllowsBYOKProviders(),
		usesCloudBilling:    p.UsesCloudBilling(),
		releaseSource:       p.ReleaseSource(),
		deploymentMode:      p.DeploymentMode(),
	}
}

func TestInstallProfileFromLicense(t *testing.T) {
	v4Deployment := func(connectivity, regionName, aiSource string) *LicenseDeployment {
		d := &LicenseDeployment{Connectivity: connectivity, Region: regionName}
		d.AI.Source = aiSource
		return d
	}

	tests := []struct {
		name   string
		claims LicenseClaims
		want   profileExpectations
	}{
		{
			name:   "empty claims",
			claims: LicenseClaims{},
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:   "connected only partial claims",
			claims: LicenseClaims{Connectivity: "connected", Region: "eu"},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					Region:       "eu",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name: "connected with Nullify AI gateway v4 without local credits",
			claims: LicenseClaims{
				Region:     "eu",
				Deployment: v4Deployment("connected", "eu", "nullify-gateway"),
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceNullifyGateway,
					AIMode:       AIModeNullifyGateway,
					BillingMode:  BillingModeRemote,
					Region:       "eu",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name: "connected with Nullify AI gateway and local credits leaves billing mode unset",
			claims: LicenseClaims{
				Connectivity: "connected",
				AISource:     "nullify-gateway",
				LocalCredits: json.RawMessage(`{"prices":{}}`),
				Region:       "au",
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceNullifyGateway,
					AIMode:       AIModeNullifyGateway,
					Region:       "au",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name: "legacy single nullifyGateway AI mode",
			claims: LicenseClaims{
				BillingModes: []string{"remote"},
				AIModes:      []string{"nullifyGateway"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					AIMode:      AIModeNullifyGateway,
					BillingMode: BillingModeRemote,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name: "connected BYOK with an explicit provider mode",
			claims: LicenseClaims{
				Region:       "us",
				BillingModes: []string{"local"},
				AIModes:      []string{"byo"},
				Deployment:   v4Deployment("connected", "us", "byok"),
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceBYOK,
					AIMode:       AIModeBYO,
					BillingMode:  BillingModeLocal,
					Region:       "us",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name: "connected with customer gateway AI mode",
			claims: LicenseClaims{
				Connectivity: "connected",
				BillingModes: []string{"local"},
				AIModes:      []string{"customerGateway"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AIMode:       AIModeCustomerGateway,
					BillingMode:  BillingModeLocal,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name: "legacy single byo AI mode",
			claims: LicenseClaims{
				AIModes:      []string{"byo"},
				BillingModes: []string{"local", "remote"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					AIMode: AIModeBYO,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name: "legacy multiple AI modes leave mode unset",
			claims: LicenseClaims{
				AIModes:      []string{"byo", "customerGateway"},
				BillingModes: []string{"local", "remote"},
			},
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name: "air-gapped v4 overrides multiple billing modes",
			claims: LicenseClaims{
				Region:       "us",
				BillingModes: []string{"local", "offline"},
				Deployment:   v4Deployment("airgapped", "us", "byok"),
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityAirgapped,
					AISource:     AISourceBYOK,
					BillingMode:  BillingModeOffline,
					Region:       "us",
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
		{
			name: "legacy offline billing mode without connectivity claim",
			claims: LicenseClaims{
				BillingModes: []string{"offline"},
				AIModes:      []string{"customerGateway"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityAirgapped,
					AIMode:       AIModeCustomerGateway,
					BillingMode:  BillingModeOffline,
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observeInstallProfile(InstallProfileFromLicense(tt.claims))
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInstallProfileFrom(t *testing.T) {
	euEndpoints, ok := region.Lookup(region.EU)
	require.True(t, ok)
	usEndpoints, ok := region.Lookup(region.US)
	require.True(t, ok)

	connectedGateway := LicenseClaims{
		Connectivity: "connected",
		Region:       "eu",
		AISource:     "nullify-gateway",
	}
	airgappedLicense := LicenseClaims{
		Connectivity: "airgapped",
		Region:       "us",
		AISource:     "byok",
	}
	legacyOfflineLicense := LicenseClaims{
		BillingModes: []string{"offline"},
		AIModes:      []string{"customerGateway"},
	}
	uppercaseRegion := LicenseClaims{
		Region: "EU",
	}
	invalidRegion := LicenseClaims{
		Region: "unknown",
	}

	tests := []struct {
		name     string
		saved    profile.Install
		hasSaved bool
		distURL  string
		claims   *LicenseClaims
		want     profileExpectations
	}{
		{
			name: "unconfigured",
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:     "saved connected profile resolves region distribution URL",
			saved:    profile.Install{Name: "prod", Region: "eu", Connectivity: profile.Connected},
			hasSaved: true,
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity:    ConnectivityConnected,
					Region:          "eu",
					DistributionURL: euEndpoints.DistributionURL,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:     "explicit distURL overrides saved profile distURL and licence region",
			saved:    profile.Install{Name: "prod", Region: "us", DistURL: "https://profile.example.com"},
			hasSaved: true,
			distURL:  "https://flag.example.com",
			claims:   &connectedGateway,
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity:    ConnectivityConnected,
					AISource:        AISourceNullifyGateway,
					AIMode:          AIModeNullifyGateway,
					BillingMode:     BillingModeRemote,
					Region:          "eu",
					DistributionURL: "https://flag.example.com",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name:     "saved air-gapped CLI profile blocks even offline artifact downloads",
			saved:    profile.Install{Name: "airgap", Region: "us", Connectivity: profile.Airgapped},
			hasSaved: true,
			claims:   &connectedGateway,
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity:     ConnectivityAirgapped,
					AISource:         AISourceNullifyGateway,
					AIMode:           AIModeNullifyGateway,
					BillingMode:      BillingModeRemote,
					Region:           "eu",
					DistributionURL:  euEndpoints.DistributionURL,
					ProfileAirgapped: true,
				},
				airgapped:          true,
				effectiveConn:      ConnectivityAirgapped,
				usesNullifyGateway: true,
				usesCloudBilling:   true,
				releaseSource:      ReleaseSourceOfflineBundle,
				deploymentMode:     DeploymentModeAirgapped,
			},
		},
		{
			name:   "air-gapped licence on connected machine allows offline artifact downloads only",
			claims: &airgappedLicense,
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity:    ConnectivityAirgapped,
					AISource:        AISourceBYOK,
					BillingMode:     BillingModeOffline,
					Region:          "us",
					DistributionURL: usEndpoints.DistributionURL,
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
		{
			name:     "saved connected profile does not override legacy offline licence",
			saved:    profile.Install{Name: "prod", Region: "eu", Connectivity: profile.Connected},
			hasSaved: true,
			claims:   &legacyOfflineLicense,
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity:    ConnectivityAirgapped,
					AIMode:          AIModeCustomerGateway,
					BillingMode:     BillingModeOffline,
					Region:          "eu",
					DistributionURL: euEndpoints.DistributionURL,
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
		{
			name:   "uppercase licence region resolves distribution URL",
			claims: &uppercaseRegion,
			want: profileExpectations{
				profile: InstallProfile{
					Region:          "EU",
					DistributionURL: euEndpoints.DistributionURL,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:   "unknown licence region leaves distribution URL empty",
			claims: &invalidRegion,
			want: profileExpectations{
				profile: InstallProfile{
					Region: "unknown",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observeInstallProfile(InstallProfileFrom(tt.saved, tt.hasSaved, tt.distURL, tt.claims))
			require.Equal(t, tt.want, got)
		})
	}
}

func TestChartValuesInstallProfile(t *testing.T) {
	tests := []struct {
		name   string
		values *chartValues
		want   profileExpectations
	}{
		{
			name:   "nil values",
			values: nil,
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:   "empty facts",
			values: &chartValues{},
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name:   "connected Nullify gateway with remote billing",
			values: &chartValues{facts: chartFacts{BillingMode: "remote", AIMode: "nullifyGateway"}},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceNullifyGateway,
					AIMode:       AIModeNullifyGateway,
					BillingMode:  BillingModeRemote,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name:   "connected BYOK with local billing",
			values: &chartValues{facts: chartFacts{BillingMode: "local", AIMode: "byo"}},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceBYOK,
					AIMode:       AIModeBYO,
					BillingMode:  BillingModeLocal,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name:   "connected customer gateway with local billing",
			values: &chartValues{facts: chartFacts{BillingMode: "local", AIMode: "customerGateway"}},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceBYOK,
					AIMode:       AIModeCustomerGateway,
					BillingMode:  BillingModeLocal,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name:   "air-gapped offline billing with customer gateway",
			values: &chartValues{facts: chartFacts{BillingMode: "offline", AIMode: "customerGateway"}},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityAirgapped,
					AISource:     AISourceBYOK,
					AIMode:       AIModeCustomerGateway,
					BillingMode:  BillingModeOffline,
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
		{
			name:   "offline billing with nullifyGateway reports cloud billing false",
			values: &chartValues{facts: chartFacts{BillingMode: "offline", AIMode: "nullifyGateway"}},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityAirgapped,
					AISource:     AISourceNullifyGateway,
					AIMode:       AIModeNullifyGateway,
					BillingMode:  BillingModeOffline,
				},
				airgapped:          true,
				effectiveConn:      ConnectivityAirgapped,
				canDownloadOffline: true,
				usesNullifyGateway: true,
				releaseSource:      ReleaseSourceOfflineBundle,
				deploymentMode:     DeploymentModeAirgapped,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observeInstallProfile(tt.values.InstallProfile())
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInstallProfileFromState(t *testing.T) {
	tests := []struct {
		name  string
		state *InstallState
		want  profileExpectations
	}{
		{
			name:  "nil state",
			state: nil,
			want: profileExpectations{
				profile:             InstallProfile{},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
		{
			name: "connected gateway state",
			state: &InstallState{
				License: InstallLicense{Connectivity: "connected", Region: "eu", AISource: "nullify-gateway"},
				Modes:   InstallModes{Billing: "remote", AI: "nullifyGateway"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceNullifyGateway,
					AIMode:       AIModeNullifyGateway,
					BillingMode:  BillingModeRemote,
					Region:       "eu",
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesNullifyGateway:  true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedGateway,
			},
		},
		{
			name: "connected BYOK state infers connectivity and AI source from modes",
			state: &InstallState{
				Modes: InstallModes{Billing: "local", AI: "customerGateway"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					AISource:     AISourceBYOK,
					AIMode:       AIModeCustomerGateway,
					BillingMode:  BillingModeLocal,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				usesCustomerGateway: true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeConnectedBYOK,
			},
		},
		{
			name: "air-gapped state inferred from offline billing",
			state: &InstallState{
				Modes: InstallModes{Billing: "offline"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityAirgapped,
					BillingMode:  BillingModeOffline,
				},
				airgapped:           true,
				effectiveConn:       ConnectivityAirgapped,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				releaseSource:       ReleaseSourceOfflineBundle,
				deploymentMode:      DeploymentModeAirgapped,
			},
		},
		{
			name: "partial state with local billing only",
			state: &InstallState{
				Modes: InstallModes{Billing: "local"},
			},
			want: profileExpectations{
				profile: InstallProfile{
					Connectivity: ConnectivityConnected,
					BillingMode:  BillingModeLocal,
				},
				effectiveConn:       ConnectivityConnected,
				canCallDistribution: true,
				canDownloadOffline:  true,
				allowsBYOKProviders: true,
				usesCloudBilling:    true,
				releaseSource:       ReleaseSourceDistribution,
				deploymentMode:      DeploymentModeUnknown,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observeInstallProfile(InstallProfileFromState(tt.state))
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSettingsInstallProfile(t *testing.T) {
	airgappedPath, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-airgap", Connectivity: "airgapped", Region: "us"}, "cred")
	gatewayClaims := LicenseClaims{ID: "lic-gw", Connectivity: "connected", AISource: "nullify-gateway", Region: "eu"}
	missingPath := filepath.Join(t.TempDir(), "missing.json")

	tests := []struct {
		name     string
		settings *settings
		wantMode DeploymentMode
		wantAir  bool
	}{
		{
			name:     "installLicense overrides licence file path",
			settings: &settings{g: globalOptions{license: airgappedPath}, installLicense: &installLicenseFile{parsedLicense: parsedLicense{claims: gatewayClaims}}},
			wantMode: DeploymentModeConnectedGateway,
			wantAir:  false,
		},
		{
			name:     "licence file path is read when installLicense is nil",
			settings: &settings{g: globalOptions{license: airgappedPath}},
			wantMode: DeploymentModeAirgapped,
			wantAir:  true,
		},
		{
			name:     "unreadable licence file preserves saved air-gapped profile",
			settings: &settings{g: globalOptions{license: missingPath, hasProfile: true, profile: profile.Install{Name: "lab", Connectivity: profile.Airgapped}}},
			wantMode: DeploymentModeAirgapped,
			wantAir:  true,
		},
		{
			name:     "unreadable licence file without air-gapped profile stays partial",
			settings: &settings{g: globalOptions{license: missingPath}},
			wantMode: DeploymentModeUnknown,
			wantAir:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.settings.installProfile()
			require.Equal(t, tt.wantMode, got.DeploymentMode())
			require.Equal(t, tt.wantAir, got.IsAirgapped())
		})
	}
}

func TestDistributionClientPolicy(t *testing.T) {
	bundle := LicenseBundle{License: json.RawMessage(`{"format":"f","key_id":"k","payload":"e30","signature":"s"}`), Credential: "token"}
	connected := LicenseClaims{ID: "lic-conn", Region: "eu", Connectivity: "connected"}
	airgapped := LicenseClaims{ID: "lic-air", Region: "eu", Connectivity: "airgapped"}

	tests := []struct {
		name       string
		settings   *settings
		claims     LicenseClaims
		purpose    licensePurpose
		wantClient bool
		wantErr    error
	}{
		{
			name:       "custom distribution host with deployment region",
			settings:   &settings{g: globalOptions{distURL: "https://proxy.example.com"}},
			claims:     LicenseClaims{Connectivity: "connected", Deployment: &LicenseDeployment{Region: "us"}},
			wantClient: true,
		},
		{
			name:       "connected profile with connected licence",
			settings:   &settings{},
			claims:     connected,
			wantClient: true,
		},
		{
			name:     "connected machine refuses normal call for air-gapped licence",
			settings: &settings{},
			claims:   airgapped,
			wantErr:  errAirgapped,
		},
		{
			name:       "connected machine allows offline artifact download for air-gapped licence",
			settings:   &settings{},
			claims:     airgapped,
			purpose:    forDownload,
			wantClient: true,
		},
		{
			name:     "air-gapped profile refuses offline artifact download for air-gapped licence",
			settings: &settings{g: globalOptions{hasProfile: true, profile: profile.Install{Name: "lab", Connectivity: profile.Airgapped}}},
			claims:   airgapped,
			purpose:  forDownload,
			wantErr:  errAirgapped,
		},
		{
			name:     "air-gapped profile refuses offline artifact download for connected licence",
			settings: &settings{g: globalOptions{hasProfile: true, profile: profile.Install{Name: "lab", Connectivity: profile.Airgapped}}},
			claims:   connected,
			purpose:  forDownload,
			wantErr:  errAirgapped,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := tt.settings.distributionClient(parsedLicense{bundle: bundle, claims: tt.claims}, nil, tt.purpose)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantClient, client != nil)
			if tt.wantClient {
				require.True(t, client.PreferRegistryReplica)
				require.False(t, client.DisableRegistryReplica)
			}
		})
	}

	const (
		primary = "123456789012.dkr.ecr.ap-southeast-2.amazonaws.com/nullify"
		replica = "123456789012.dkr.ecr.eu-central-1.amazonaws.com/nullify"
	)
	for _, tt := range []struct {
		name        string
		saved       profile.Install
		claims      LicenseClaims
		registry    string
		managed     bool
		wantReplica bool
	}{
		{name: "EU profile without a licence region", saved: profile.Install{Region: "eu"}, wantReplica: true},
		{name: "US profile through a proxy", saved: profile.Install{Region: "us", DistURL: "https://proxy.example.com"}, wantReplica: true},
		{name: "managed pulls without a registry pin", saved: profile.Install{Region: "us"}, managed: true, wantReplica: true},
		{name: "AU profile", saved: profile.Install{Region: "au"}},
		{name: "no region despite a regional URL", saved: profile.Install{DistURL: "https://distribution.eu.nullify.ai"}},
		{name: "licence region overrides the profile", saved: profile.Install{Region: "eu"}, claims: LicenseClaims{Region: "au"}},
		{name: "managed primary overrides the licence", claims: connected, registry: primary, managed: true},
		{name: "managed primary overrides the profile", saved: profile.Install{Region: "us"}, registry: primary, managed: true},
		{name: "managed replica overrides the profile", saved: profile.Install{Region: "au"}, registry: replica, managed: true, wantReplica: true},
		{name: "custom managed registry", saved: profile.Install{Region: "eu"}, registry: "mirror.example.com", managed: true},
		{name: "unmanaged registry leaves the profile in effect", saved: profile.Install{Region: "eu"}, registry: primary, wantReplica: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := settings{g: globalOptions{hasProfile: true, profile: tt.saved}}
			var values *chartValues
			if tt.managed || tt.registry != "" {
				values = &chartValues{}
				values.Advanced.Images.Registry = tt.registry
				values.Advanced.Images.PullCredentials.Enabled = tt.managed
			}

			client, err := s.distributionClient(parsedLicense{bundle: bundle, claims: tt.claims}, values, forOperation)

			require.NoError(t, err)
			require.Equal(t, tt.wantReplica, client.PreferRegistryReplica)
			require.Equal(t, !tt.wantReplica, client.DisableRegistryReplica)
		})
	}
}
