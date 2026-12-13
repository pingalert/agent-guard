/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/approval-inbox.spec.ts).
//
// risk breakdown for one HITL ApprovalRequest. It renders the merged public
// contract of (api/openapi/fragments/p4-hitl-approval.yaml): top-level
// risk_score 0..100 and risk_breakdown[] items of exactly {factor, points}, at most 16,
// factor ^[a-z][a-z0-9_]{0,31}$, points -100..100. (The spec's {factor,delta,score} item
// shape is not on the wire; this follows the merged contract.)
//
// The score is a display value reported with the request; the deterministic Go score
// (internal/modules/governance/risk) is recomputed by the Tool Gateway on
// resume. This module never scores, fetches or calls a model: it only maps and renders the
// server's numbers. The only arithmetic is a consistency check that the clamped sum of the
// reported points equals the reported score. The breakdown is requester-reported, so factor
// names outside the Go scorer's set are rendered as "Unrecognized factor", never verbatim.

export const FACTOR_LABELS: Readonly<Record<string, string>> = {
  base_risk: 'Tool base risk',
  environment: 'Environment',
  blast_radius: 'Blast radius',
  reversibility: 'Irreversible action',
  trust: 'Agent trust',
  chain_depth: 'Delegation depth',
  labels: 'Sensitive labels',
  invalid_input: 'Unclassifiable input',
};

export const MAX_FACTORS = 16;
const FACTOR = /^[a-z][a-z0-9_]{0,31}$/;

/** factor is null when the name is not one of FACTOR_LABELS (never rendered verbatim). */
export interface RiskFactorView { factor: string | null; points: number }
export interface RiskView { score: number; factors: RiskFactorView[]; total: number; consistent: boolean }

function isInt(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

/** Strictly maps risk_score and risk_breakdown of one wire ApprovalRequest; anything unverifiable is null. */
export function toRiskView(raw: unknown): RiskView | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (!isInt(r.risk_score, 0, 100) || !Array.isArray(r.risk_breakdown) || r.risk_breakdown.length > MAX_FACTORS) return null;
  const seen = new Set<string>();
  const factors: RiskFactorView[] = [];
  let sum = 0;
  for (const item of r.risk_breakdown as unknown[]) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
    const keys = Object.keys(item);
    if (keys.length !== 2 || !keys.includes('factor') || !keys.includes('points')) return null;
    const { factor, points } = item as { factor: unknown; points: unknown };
    if (typeof factor !== 'string' || !FACTOR.test(factor) || seen.has(factor) || !isInt(points, -100, 100)) return null;
    seen.add(factor);
    sum += points;
    factors.push({ factor: Object.hasOwn(FACTOR_LABELS, factor) ? factor : null, points });
  }
  const total = Math.min(100, Math.max(0, sum));
  return { score: r.risk_score, factors, total, consistent: total === r.risk_score };
}

function signed(points: number): string {
  return points < 0 ? `−${-points}` : `+${points}`;
}

export function RiskBreakdown({ risk }: { risk: RiskView }) {
  const widest = Math.max(1, ...risk.factors.map((f) => Math.abs(f.points)));
  return (
    <section className="risk-breakdown" data-testid="risk-breakdown" aria-label="Risk breakdown">
      <p className="risk-score">
        Reported risk score <strong data-testid="risk-score">{risk.score}</strong> / 100
      </p>
      {risk.factors.length === 0 ? (
        <p data-testid="risk-empty">No breakdown was reported with this request.</p>
      ) : (
        <table className="risk-factors">
          <thead><tr><th scope="col">Factor</th><th scope="col">Points</th><th scope="col" aria-hidden="true" /></tr></thead>
          <tbody>
            {risk.factors.map((f, i) => (
              <tr key={f.factor ?? `unrecognized-${i}`} data-factor={f.factor ?? 'unrecognized'} data-points={f.points}>
                <th scope="row">{f.factor ? FACTOR_LABELS[f.factor] : 'Unrecognized factor'}</th>
                <td className="risk-points">{signed(f.points)}</td>
                <td aria-hidden="true">
                  {/* SVG presentation attributes, not a style attribute: the strict CSP ignores
                      server-rendered style="". Colour and opacity are .risk-bar rules in app/globals.css. */}
                  <svg className={f.points < 0 ? 'risk-bar risk-bar-negative' : 'risk-bar'} width={`${(Math.abs(f.points) / widest) * 8}em`}
                    height="0.5em" focusable="false"><rect width="100%" height="100%" /></svg>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!risk.consistent && (
        <p className="risk-mismatch" role="note" data-testid="risk-mismatch">
          The factors add up to {risk.total}, not the reported {risk.score}. The tool gateway recomputes the score before the call runs.
        </p>
      )}
      <p className="risk-note">Shown as reported with the request. Approving does not change the score: the tool gateway recomputes it when the call resumes.</p>
    </section>
  );
}
