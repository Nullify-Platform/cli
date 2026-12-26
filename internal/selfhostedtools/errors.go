package selfhostedtools

import "errors"

var (
	// ErrUnknownAction is returned for an action name that is not in Actions.
	ErrUnknownAction = errors.New("unknown selfhosted action")
	// ErrReadAction is returned when a read action is planned or applied.
	ErrReadAction = errors.New("this action changes nothing; run it directly")
	// ErrWriteAction is returned when a write action is run without a plan.
	ErrWriteAction = errors.New("this action changes the installation; plan it first")
	// ErrInvalidArgs is returned for arguments that the action does not accept.
	ErrInvalidArgs = errors.New("invalid arguments")
	// ErrUnknownPlan is returned for a plan id that this process did not make,
	// that was applied already or that expired.
	ErrUnknownPlan = errors.New("unknown or expired plan; make a new plan")
	// ErrNoKubeContext is returned for a change with no explicit kube
	// context.
	ErrNoKubeContext = errors.New("a change needs an explicit kube context: pass kube_context, set K8S_CONTEXT, or select an install profile with a kube context (nullify selfhosted install add)")
	// ErrStalePlan is returned when the installation changed after the plan.
	ErrStalePlan = errors.New("the installation changed after the plan; make a new plan")
	// ErrNotConfirmed is returned when an apply has no confirmation.
	ErrNotConfirmed = errors.New("apply needs confirm set to true")
	// ErrReleaseNotConfirmed is returned when the apply of a change that
	// cannot be undone does not give the value of the preview.
	ErrReleaseNotConfirmed = errors.New("this change cannot be undone: show the user the preview, ask for its confirmRelease value, make a new plan and give the value in confirm_release")
	// ErrNoFacts is returned when the status output has none of the facts
	// that identify the installed release, or when the dry run of a new
	// release does not say that the release is absent.
	ErrNoFacts = errors.New("the status or dry run output does not identify the release")
	// ErrCommandFailed is returned when the command returns an error.
	ErrCommandFailed = errors.New("selfhosted command failed")
	// ErrNoConfirmation is returned when the preview of an action that cannot
	// be undone gives no value to confirm it.
	ErrNoConfirmation = errors.New("the preview gives no confirmRelease value")
	// ErrPlanMismatch is returned when the action or the arguments of an
	// apply are not those of the plan. The plan is dropped.
	ErrPlanMismatch = errors.New("the action and args of the apply are not those of the plan; make a new plan")
	// ErrApplyRunning is returned when an apply starts while another apply
	// of this process still runs.
	ErrApplyRunning = errors.New("another change is still running; read apply_status")
	// ErrUnknownOperation is returned for an operation id that this process
	// did not start.
	ErrUnknownOperation = errors.New("this process started no such operation; maintenance_status shows the journal of an upgrade in the cluster")
)

var (
	errNotBool     = errors.New("must be a boolean")
	errNotInt      = errors.New("must be an integer")
	errNotString   = errors.New("must be a string")
	errNotList     = errors.New("must be a list of strings")
	errListLength  = errors.New("must have")
	errOutOfRange  = errors.New("must be from")
	errEmpty       = errors.New("must not be empty")
	errTooLong     = errors.New("must be at most")
	errLeadingDash = errors.New("must not start with -")
	errControl     = errors.New("must not contain control characters")
	errPanic       = errors.New("the command stopped unexpectedly")
)
