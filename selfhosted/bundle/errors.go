package bundle

import "errors"

var (
	// ErrUnsafeEntry is returned for a bundle entry that could write outside the bundle directory, or that is
	// not a plain file or directory.
	ErrUnsafeEntry = errors.New("unsafe bundle entry")
	// ErrBadBundle is returned when a bundle does not have the layout of an offline bundle.
	ErrBadBundle = errors.New("not an offline bundle")
	// ErrChanged is returned when a bundle changed on disk between the check and the import.
	ErrChanged = errors.New("the bundle changed during the import")
	// ErrBadInfra is returned when the Terraform module archive of a release does not unpack.
	ErrBadInfra = errors.New("not a Terraform module archive")
	// ErrNotMirrored is returned when the target registry does not have an image that the mirror copied.
	ErrNotMirrored = errors.New("the target registry does not have these copied images")
	// ErrInfraExists is returned when both directories for the Terraform modules have other content.
	ErrInfraExists = errors.New("the Terraform modules were not unpacked")
)
