package agentbackend

import "github.com/nullify-platform/cli/internal/agentbackend/streamparse"

// ToolEvent describes a structured tool invocation or completion parsed from an external CLI stream.
type ToolEvent = streamparse.ToolEvent

// StreamUpdate is one live update parsed from an external CLI stream.
type StreamUpdate = streamparse.StreamUpdate

// RunResult is the final answer of one provider turn and its provider session ID.
type RunResult = streamparse.RunResult

type streamParser = streamparse.Parser

func newStreamParser(name string, onUpdate func(StreamUpdate)) streamParser {
	return streamparse.New(name, onUpdate)
}

func decodeOutput(name string, data []byte) (string, error) {
	return streamparse.DecodeOutput(name, data)
}
