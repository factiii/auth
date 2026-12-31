import { useCallback, useEffect, useState } from 'react';
import type { inferRouterOutputs } from '@trpc/server';
import { trpc, getErrorMessage } from '../trpc';
import type { AppRouter } from '../../../server/trpc';

type Grant = inferRouterOutputs<AppRouter>['auth']['oauth']['myGrants'][number];

type State =
  | { kind: 'loading' }
  | { kind: 'ready'; grants: Grant[] }
  | { kind: 'error'; message: string };

/** The apps a user has connected to their account, each with a Disconnect button. */
export function ConnectedAppsPage() {
  const [state, setState] = useState<State>({ kind: 'loading' });

  const load = useCallback(() => {
    trpc.auth.oauth.myGrants
      .query()
      .then((grants) => setState({ kind: 'ready', grants }))
      .catch((err) => setState({ kind: 'error', message: getErrorMessage(err) }));
  }, []);

  useEffect(load, [load]);

  const disconnect = async (clientId: string) => {
    try {
      await trpc.auth.oauth.revokeGrant.mutate({ clientId });
      load();
    } catch (err) {
      setState({ kind: 'error', message: getErrorMessage(err) });
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-card" data-testid="connected-apps">
        <h1>Connected apps</h1>
        {state.kind === 'loading' && <p>Loading...</p>}
        {state.kind === 'error' && (
          <div className="error" data-testid="connected-apps-error">
            {state.message}
          </div>
        )}
        {state.kind === 'ready' && state.grants.length === 0 && (
          <p data-testid="connected-apps-empty">No apps are connected to your account.</p>
        )}
        {state.kind === 'ready' &&
          state.grants.map((grant) => (
            <div key={grant.clientId} data-testid="connected-app">
              <strong>{grant.clientName}</strong>
              <p>{grant.scopes.join(', ')}</p>
              <button
                className="btn-secondary"
                data-testid="disconnect-app"
                onClick={() => disconnect(grant.clientId)}
              >
                Disconnect
              </button>
            </div>
          ))}
      </div>
    </div>
  );
}
