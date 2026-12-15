package registrycred

import "errors"

// ErrInvalidTokenServiceURL is returned for a token service URL that is not
// an https URL with a host.
var ErrInvalidTokenServiceURL = errors.New("registrycred: invalid token service URL")

// ErrInvalidLicenseFile is returned when the licence file is not JSON.
var ErrInvalidLicenseFile = errors.New("registrycred: the licence file is not JSON")

// ErrRefused is returned when the token service refuses the licence: it does
// not verify, is not active, has no access to releases or used its daily
// quota.
var ErrRefused = errors.New("registrycred: the token service refused the licence")

// ErrTokenService is returned when the token service cannot be reached or
// returns an answer that is not a valid credential.
var ErrTokenService = errors.New("registrycred: the token service failed")

// ErrWrongSecretType is returned when the image pull secret to refresh is a
// Secret of another type than SecretType, which the refresh does not change.
var ErrWrongSecretType = errors.New("registrycred: the image pull secret is of another type")
