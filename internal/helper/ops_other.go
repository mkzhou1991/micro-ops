//go:build !linux

package helper

import "context"

type unsupportedOps struct{}

func platformOps(p Policy) Ops { return unsupportedOps{} }

func errUnsupported() (any, error) {
	return nil, codeErr("helper_unavailable", "this helper operation is only supported on Linux hosts")
}

func (unsupportedOps) HostInfo(context.Context) (any, error)     { return errUnsupported() }
func (unsupportedOps) Diagnostics(context.Context) (any, error)  { return errUnsupported() }
func (unsupportedOps) ServicesList(context.Context) (any, error) { return errUnsupported() }
func (unsupportedOps) ServiceAction(context.Context, string, string) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) ContainersList(context.Context) (any, error) { return errUnsupported() }
func (unsupportedOps) ContainerAction(context.Context, string, string) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) ContainerLogs(context.Context, string, int) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) LogsTail(context.Context, string, string, string, int) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) CleanupPreview(context.Context, string, int) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) CleanupExecute(context.Context, string, int) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) ProcessList(context.Context, int) (any, error) { return errUnsupported() }
func (unsupportedOps) ProcessSignal(context.Context, int, int64) (any, error) {
	return errUnsupported()
}
func (unsupportedOps) NetworkPorts(context.Context) (any, error)      { return errUnsupported() }
func (unsupportedOps) NetworkFlows(context.Context, int) (any, error) { return errUnsupported() }
func (unsupportedOps) ThreatSignals(context.Context) (any, error)     { return errUnsupported() }
func (unsupportedOps) PortACLStatus(context.Context) (any, error)     { return errUnsupported() }
func (unsupportedOps) PortACLApply(context.Context, map[string]any) (any, error) {
	return errUnsupported()
}
