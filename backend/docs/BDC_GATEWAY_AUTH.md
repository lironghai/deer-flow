# BDC trusted gateway login

The BDC portal authenticates the employee through CAS and forwards
`GET /api/v1/auth/callback/bdc-gateway/login` to DeerFlow. DeerFlow authenticates
the gateway request, issues a browser session, and redirects to `/workspace`.
Expose the callback, workspace, API and frontend assets through the BDC origin.
The redirect assumes DeerFlow's root routes are available on that origin.

Configure these environment variables on the DeerFlow Gateway.

| Variable | Value |
| --- | --- |
| `DEER_FLOW_BDC_GATEWAY_AUTH_ENABLED` | Set to `1` to enable the callback and per-request API authentication. |
| `DEER_FLOW_BDC_GATEWAY_KEY_ID` | Identifier shared with the BDC signer in signed mode. |
| `DEER_FLOW_BDC_GATEWAY_HMAC_SECRET` | Standard Base64 for a dedicated 32-byte key in signed mode. Leave blank to test the callback using an existing DeerFlow session. |
| `DEER_FLOW_BDC_GATEWAY_REDIS_URL` | Shared Redis URL for one-time login assertions in signed mode. Install the `redis` extra when running from source. |
| `DEER_FLOW_BDC_GATEWAY_AUTO_CREATE` | Set to `1` to create accounts for previously unbound employees as ordinary users. |

## Test the HTTP callback with an existing DeerFlow session

Set `DEER_FLOW_BDC_GATEWAY_AUTH_ENABLED=1` and leave the HMAC secret blank.
Log in to DeerFlow as the already bound user. Send the existing session cookie
along with `X-User-Id` and `X-User-Email` to the HTTPS callback. The fields must
match the current account's BDC binding and email. The callback returns 401
without a valid session and 403 for a different or unbound identity. This mode
skips Redis nonce reservation and only exercises an existing account binding.

Set a nonempty HMAC secret when the gateway is ready to perform signed login
and provision new users. While the secret is blank, use the existing DeerFlow
session to call `GET /api/v1/auth/me`. The BDC identity headers by themselves
return 401.

## Call APIs through BDC

An authenticated BDC client calls its target API directly through the BDC
gateway. The gateway replaces identity headers and signs each outgoing request.
The DeerFlow Gateway verifies the signature, consumes its nonce, and looks up
the DeerFlow account via the BDC ID. It applies that account's ordinary API
permissions and owner checks. The caller can start with
`GET /api/v1/auth/me` and compare the returned ID with the existing DeerFlow UUID.

The signed flow uses a signature on each request and skips the DeerFlow
browser login and callback. It covers HTTP API routes including `/auth/me`. Browser
account management uses the existing DeerFlow session. Before signing
browser-initiated writes, the BDC gateway must enforce its session's CSRF
policy. Keep the proxy-to-DeerFlow traffic on a trusted transport and turn off
shared caching for authenticated API responses.

## Configure the signed BDC gateway

Configure the BDC gateway to clear and replace all assertion headers, populate
the ID and email from the authenticated BDC account, and use the public HTTPS
scheme when forwarding requests so DeerFlow emits secure cookies.

Sign the following values as nine LF-separated ASCII lines without a trailing LF.

1. `DEERFLOW-BDC-HMAC-SHA256-V1`
2. `deerflow`
3. `X-Proxy-Key-Id`
4. `X-Proxy-Timestamp` in Unix seconds
5. `X-Proxy-Nonce` as 32 lowercase hexadecimal characters
6. The actual HTTP method
7. The raw path and query received by DeerFlow, including percent encoding and parameter order. Use `/api/v1/auth/callback/bdc-gateway/login` for the browser callback.
8. `X-User-Id` as the positive decimal BDC ID
9. `X-User-Email` as the signed corporate email

Send `X-Proxy-Signature-Version: 1` and put the lowercase hexadecimal
HMAC-SHA256 digest in `X-Proxy-Signature`. The timestamp window is 60 seconds.
The Gateway reserves each nonce in shared Redis for 180 seconds. Sign each
request with a fresh nonce.

Reserve `bdc-gateway` for this integration in your OIDC provider configuration.
An existing `bdc-gateway` binding resolves to the original DeerFlow UUID.
An email collision requires an explicit binding. After verifying the BDC
identity and DeerFlow UUID, run this command from `backend/` against the
same database as the Gateway.

```bash
uv run python -m app.gateway.auth.bdc_gateway --user-id <deerflow-uuid> --bdc-id <verified-bdc-id>
```

The command can be rerun for the same pair. It rejects identities already
assigned to a different account and accounts that already have a different
external binding.
