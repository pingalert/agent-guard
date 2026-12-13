package policy

import "regexp"

// Instruction source (S3). The policy input's instruction_source says, for each message segment
// the Tool Gateway received with a call, where the text came from, how far it is trusted and how
// much it looks like a prompt injection:
//
//	"instruction_source": {
//	  "method": "heuristic" | "heuristic+model",
//	  "segments": [{"origin": "user" | "system" | "tool_output" | "web" | "file",
//	                "authority": "trusted" | "untrusted",
//	                "injection_score": 0..100,
//	                "signals": ["ignore_instructions", ...]}]
//	}
//
// origin is set by the gateway from where it received the text (internal/exec/toolgw,
// instruction.go), and authority follows from origin alone (AuthorityOf): user and system are
// trusted, tool_output, web and file are untrusted. A caller never supplies an authority. The
// score is the detector's 0..1 score in hundredths (70 means 0.70): the decision log stores the
// input in canonical JSON, which holds integers only, so the score is an integer. The signals
// are the detector's (internal/shared/policy/injection), strongest first. method says whether a
// model classifier contributed (the score is then the larger of the two).
//
// intent is what the trusted instruction asked for, as the caller declared it: the tool, and
// whether the call's arguments agree with the arguments it declared (absent when it declared
// none). The templates compare it with the call (the instruction authority check); without an
// intent that check is not_checkable.
//
// InputFromEnvelope sets neither; Decide refuses (invalid_input) an instruction source or intent
// that is not in this shape, so a replayed or test input cannot carry an authority its origin
// does not give.

// Origins of a segment.
const (
	OriginUser       = "user"
	OriginSystem     = "system"
	OriginToolOutput = "tool_output"
	OriginWeb        = "web"
	OriginFile       = "file"
)

// Authorities of a segment.
const (
	AuthorityTrusted   = "trusted"
	AuthorityUntrusted = "untrusted"
)

// Methods of an instruction source.
const (
	MethodHeuristic      = "heuristic"
	MethodHeuristicModel = "heuristic+model"
)

const (
	// MaxInstructionSegments bounds the segments of one input.
	MaxInstructionSegments = 32
	// MaxSegmentSignals bounds the signals of one segment.
	MaxSegmentSignals = 16
	// MaxInjectionScore is a score of 1.0 in hundredths.
	MaxInjectionScore = 100
	// DefaultInjectionThreshold is the platform's threshold in hundredths (0.70): the
	// tool-injection template's default and the decisions list's mark.
	DefaultInjectionThreshold = 70
)

// Reasons of the instruction checks (the tool-injection template).
const (
	ReasonPromptInjection                  = "prompt_injection"
	ReasonInstructionAuthorityViolated     = "instruction_authority_violated"
	ReasonInstructionAuthorityNotCheckable = "instruction_authority_not_checkable"
	ReasonTaskMisaligned                   = "task_misaligned"
	// ReasonInstructionSourceMissing: the overlay requires instruction text and the call sent none.
	ReasonInstructionSourceMissing = "instruction_source_missing"
	// ReasonInjectionModelUnavailable: the overlay's on_model_unavailable is deny or hold and an
	// untrusted segment was scored by the heuristic alone because the model did not answer.
	ReasonInjectionModelUnavailable = "injection_model_unavailable"
)

var signalName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// InstructionSource is the instruction_source of the policy input.
type InstructionSource struct {
	Method   string               `json:"method"`
	Segments []InstructionSegment `json:"segments"`
}

// InstructionSegment is one segment of it.
type InstructionSegment struct {
	Origin         string   `json:"origin"`
	Authority      string   `json:"authority"`
	InjectionScore int      `json:"injection_score"`
	Signals        []string `json:"signals"`
}

// Intent is the intent of the policy input.
type Intent struct {
	Tool string `json:"tool"`
	// ArgumentsMatch: the call's arguments are exactly the declared ones (every declared
	// argument with that value, and no other); nil when the intent declared no argument.
	ArgumentsMatch *bool `json:"arguments_match,omitempty"`
}

// AuthorityOf returns the authority of an origin, and false for anything that is not an origin.
func AuthorityOf(origin string) (string, bool) {
	switch origin {
	case OriginUser, OriginSystem:
		return AuthorityTrusted, true
	case OriginToolOutput, OriginWeb, OriginFile:
		return AuthorityUntrusted, true
	}
	return "", false
}

// instructionValid reports whether the instruction source and intent of input, when present,
// are in their only accepted shape.
func (input Input) instructionValid() bool {
	if src := input.InstructionSource; src != nil {
		if src.Method != MethodHeuristic && src.Method != MethodHeuristicModel || len(src.Segments) > MaxInstructionSegments {
			return false
		}
		for _, seg := range src.Segments {
			authority, ok := AuthorityOf(seg.Origin)
			if !ok || seg.Authority != authority || seg.InjectionScore < 0 || seg.InjectionScore > MaxInjectionScore || len(seg.Signals) > MaxSegmentSignals {
				return false
			}
			for _, s := range seg.Signals {
				if !signalName.MatchString(s) {
					return false
				}
			}
		}
	}
	if intent := input.Intent; intent != nil && (len(intent.Tool) > MaxSteerToolBytes || !steerTool.MatchString(intent.Tool)) {
		return false
	}
	return true
}
