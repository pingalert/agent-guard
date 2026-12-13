import { authMode } from '../../lib/api/transport';

export const dynamic = 'force-dynamic';

// in session mode sign-in is the control API's /auth/login (forwarded
// same-origin by proxy.ts); the local preview and the unconfigured page are unchanged.
export default function Login() {
  const mode = authMode();
  const lead = mode === 'session' ? 'Sign in with your organization account. The control API issues the session; this page holds no credentials.'
    : mode === 'local' ? 'Local preview only. No credentials, production session, or tenant identity are issued.'
    : 'Authentication is not configured. Production sign-in arrives with P0-M02.';
  return <main className="login"><a href="/" className="brand">PingAlert<span> / </span>Agent Guard</a><section className="login-card">
    <p className="eyebrow accent">ACCESS / 001</p><h1>Enter the<br /><em>workspace.</em></h1>
    <p className="lead">{lead}</p>
    {mode === 'session' && <a className="button" href="/auth/login">Sign in <span aria-hidden="true">+</span></a>}
    {mode === 'local' && <a className="button" href="/auth/callback">Continue to local preview <span aria-hidden="true">+</span></a>}
    <p className="login-foot">NO CREDENTIALS REQUESTED / NO TENANT CLAIM</p>
  </section></main>;
}
