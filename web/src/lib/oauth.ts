// The OAuth authorization request reaches the console as #/oauth?<query>
// (the gateway's /oauth/authorize validated it and redirected here).

export interface AuthorizeRequest {
  responseType: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state: string;
  resource: string;
  scope: string;
}

export interface Consent {
  clientId: string;
  clientName: string;
  clientKind: "dcr" | "cimd";
  redirectHost: string;
  resource: string;
  scope: string;
}

export interface OAuthSession {
  id: string;
  clientId: string;
  clientName: string;
  created: string;
  lastUsed: string;
  expires: string;
}

const fields: [keyof AuthorizeRequest, string][] = [
  ["responseType", "response_type"],
  ["clientId", "client_id"],
  ["redirectUri", "redirect_uri"],
  ["codeChallenge", "code_challenge"],
  ["codeChallengeMethod", "code_challenge_method"],
  ["state", "state"],
  ["resource", "resource"],
  ["scope", "scope"],
];

// isConsentHash reports whether the console was opened for OAuth consent.
export const isConsentHash = (hash: string) => /^#\/oauth\?/.test(hash);

// parseAuthorize reads the request from the hash; null when it is not one.
export function parseAuthorize(hash: string): { request: AuthorizeRequest; query: string } | null {
  if (!isConsentHash(hash)) return null;
  const query = hash.slice(hash.indexOf("?") + 1);
  const params = new URLSearchParams(query);
  const request = {} as AuthorizeRequest;
  for (const [key, name] of fields) request[key] = params.get(name) ?? "";
  if (!request.clientId || !request.redirectUri) return null;
  // Re-encode only the known parameters for the consent API.
  const clean = new URLSearchParams();
  for (const [key, name] of fields) if (request[key]) clean.set(name, request[key]);
  return { request, query: clean.toString() };
}

// safeRedirect allows only http(s) or a private-use scheme, never script URLs.
export function safeRedirect(url: string): boolean {
  try {
    const u = new URL(url);
    return !["javascript:", "data:", "vbscript:", "file:", "blob:"].includes(u.protocol);
  } catch {
    return false;
  }
}
