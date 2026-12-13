// Coverage badge mapping.
//
// Maps the AGP agent registry's public fields (:
// internal/modules/governance/agent/model.go `Agent{attachment_mode,
// control_mode, observation_traces,...}`) to an honest per-agent coverage
// percentage and mode badge. The table below is copied verbatim from the
// Go CoveragePercent map (internal/exec/toolgw/observe) and MUST NOT be forked:
//
//   hosted + enforce                    = 100
//   attached + observation_traces=required = 80
//   attached + observation_traces!=required = 40  ("missing SDK")
//   protocol                            = 40
//   external                            = 20
//   discovered                          = 0
//
// Any registry value outside this closed vocabulary — or a valid
// attachment_mode/control_mode combination the table does not name, such as
// hosted+observe — fails CLOSED to an honest "unknown"/"not covered" state.
// It is never rounded up or inferred to an inflated percentage. This is the
// v1 claim boundary: per-agent coverage % and a mode badge for REGISTERED
// agents only. It never implies hosted control for SaaS vendors.

export const ATTACHMENT_MODES = ['hosted', 'attached', 'protocol', 'external', 'discovered'] as const;
export type AttachmentMode = (typeof ATTACHMENT_MODES)[number];

export const CONTROL_MODES = ['observe', 'enforce'] as const;
export type ControlMode = (typeof CONTROL_MODES)[number];

export const OBSERVATION_TRACES = ['off', 'optional', 'required'] as const;
export type ObservationTraces = (typeof OBSERVATION_TRACES)[number];

/** Shape of the fields this mapping reads from the registry's public JSON (Agent). */
export interface AgentCoverageInput {
  attachment_mode?: unknown;
  control_mode?: unknown;
  observation_traces?: unknown;
}

export type CoverageStatus = 'covered' | 'output_only' | 'not_covered' | 'unknown';

export interface CoverageBadgeV1 {
  /** Echoed back as a string (possibly empty) for display; never inferred. */
  attachment_mode: string;
  observation_traces: string;
  /** null means the registry value(s) are not in the coverage table: fail closed, never inflated. */
  coverage_percent: number | null;
  /** 'unknown' when control_mode is missing or outside the closed vocabulary. */
  mode_label: ControlMode | 'unknown';
  status: CoverageStatus;
}

function isAttachmentMode(value: unknown): value is AttachmentMode {
  return typeof value === 'string' && (ATTACHMENT_MODES as readonly string[]).includes(value);
}

function isControlMode(value: unknown): value is ControlMode {
  return typeof value === 'string' && (CONTROL_MODES as readonly string[]).includes(value);
}

function isObservationTraces(value: unknown): value is ObservationTraces {
  return typeof value === 'string' && (OBSERVATION_TRACES as readonly string[]).includes(value);
}

function asDisplayString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

const unknown = (attachment_mode: string, observation_traces: string, mode_label: ControlMode | 'unknown'): CoverageBadgeV1 => ({
  attachment_mode,
  observation_traces,
  coverage_percent: null,
  mode_label,
  status: 'unknown',
});

/**
 * Maps registry fields to an honest coverage badge. Accepts unknown/missing
 * input (presence-checked, never silently zero-valued) and fails closed.
 */
export function mapCoverage(input: AgentCoverageInput | null | undefined): CoverageBadgeV1 {
  const rawAttachment = input?.attachment_mode;
  const rawControl = input?.control_mode;
  const rawTraces = input?.observation_traces;

  const attachment_mode = asDisplayString(rawAttachment);
  const observation_traces = asDisplayString(rawTraces);
  const mode_label: ControlMode | 'unknown' = isControlMode(rawControl) ? rawControl : 'unknown';

  if (!isAttachmentMode(rawAttachment)) {
    return unknown(attachment_mode, observation_traces, mode_label);
  }

  switch (rawAttachment) {
    case 'discovered':
      return { attachment_mode, observation_traces, coverage_percent: 0, mode_label, status: 'not_covered' };

    case 'external':
      // Vendor SaaS / external agents: output-only observation, never hosted control.
      return { attachment_mode, observation_traces, coverage_percent: 20, mode_label, status: 'output_only' };

    case 'protocol':
      return { attachment_mode, observation_traces, coverage_percent: 40, mode_label, status: 'covered' };

    case 'attached': {
      if (!isObservationTraces(rawTraces)) {
        return unknown(attachment_mode, observation_traces, mode_label);
      }
      const coverage_percent = rawTraces === 'required' ? 80 : 40; // 'off' | 'optional' => missing SDK traces
      return { attachment_mode, observation_traces, coverage_percent, mode_label, status: 'covered' };
    }

    case 'hosted': {
      // The table names hosted+enforce only. hosted+observe has no entry:
      // fail closed rather than assume full coverage.
      if (mode_label !== 'enforce') {
        return unknown(attachment_mode, observation_traces, mode_label);
      }
      return { attachment_mode, observation_traces, coverage_percent: 100, mode_label, status: 'covered' };
    }
  }
}
