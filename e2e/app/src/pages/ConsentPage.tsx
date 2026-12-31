import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { inferRouterOutputs } from '@trpc/server';
import { trpc, getErrorMessage } from '../trpc';
import type { AppRouter } from '../../../server/trpc';

type Pending = inferRouterOutputs<AppRouter>['auth']['oauth']['pendingRequest'];

// One state at a time: the page never shows the buttons and an error together.
type State =
  | { kind: 'loading' }
  | { kind: 'ready'; pending: Pending }
  | { kind: 'deciding'; pending: Pending }
  | { kind: 'error'; message: string };

/**
 * The consent page of an app that is an OAuth 2.0 provider. `/oauth/authorize`
 * sends the browser here with `?request=<id>`. Everything shown comes from
 * `auth.oauth.pendingRequest`, never from the URL.
 */
export function ConsentPage() {
  const [params] = useSearchParams();
  const requestId = params.get('request') ?? '';
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    let cancelled = false;
    trpc.auth.oauth.pendingRequest
      .query({ requestId })
      .then((pending) => !cancelled && setState({ kind: 'ready', pending }))
      .catch((err) => !cancelled && setState({ kind: 'error', message: getErrorMessage(err) }));
    return () => {
      cancelled = true;
    };
  }, [requestId]);

  const decide = async (pending: Pending, approve: boolean) => {
    setState({ kind: 'deciding', pending });
    try {
      const { redirectUrl } = await trpc.auth.oauth.decide.mutate({ requestId, approve });
      window.location.assign(redirectUrl);
    } catch (err) {
      setState({ kind: 'error', message: getErrorMessage(err) });
    }
  };

  if (state.kind === 'loading') {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <p>Loading...</p>
        </div>
      </div>
    );
  }

  if (state.kind === 'error') {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <h1>Can't connect</h1>
          <div className="error" data-testid="consent-error">
            {state.message}
          </div>
        </div>
      </div>
    );
  }

  const { pending } = state;
  const busy = state.kind === 'deciding';
  return (
    <div className="auth-page">
      <div className="auth-card" data-testid="consent">
        <h1>
          Connect <span data-testid="consent-client">{pending.client.name}</span>?
        </h1>
        <p className="auth-subtitle">
          It will be able to do this with your account, and you return to{' '}
          <span data-testid="consent-host">{pending.redirectHost}</span>:
        </p>
        <ul data-testid="consent-scopes">
          {pending.scopes.map((scope) => (
            <li key={scope.name}>{scope.description}</li>
          ))}
        </ul>
        <button
          className="btn-primary"
          data-testid="consent-allow"
          disabled={busy}
          onClick={() => decide(pending, true)}
        >
          Allow
        </button>
        <button
          className="btn-secondary"
          data-testid="consent-deny"
          disabled={busy}
          onClick={() => decide(pending, false)}
        >
          Cancel
        </button>
      </div>
    </div>
  );
}
