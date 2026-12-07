// Deep links from approval notifications: /ui/?plan=<id> opens that plan in
// the approval center. Only a UUID is ever sent to the API.

const planIDPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// planFromSearch returns the plan ID of a location.search string, or ""
// when it is missing or not a UUID.
export function planFromSearch(search: string): string {
  let id = "";
  try {
    id = new URLSearchParams(search || "").get("plan") || "";
  } catch {
    return "";
  }
  id = id.trim();
  return planIDPattern.test(id) ? id.toLowerCase() : "";
}

// searchWithoutPlan drops the plan parameter once it has been handled, so a
// reload does not reopen it; other parameters are kept.
export function searchWithoutPlan(search: string): string {
  const params = new URLSearchParams(search || "");
  params.delete("plan");
  const rest = params.toString();
  return rest ? "?" + rest : "";
}

// pendingPlanKey keeps a deep-linked plan across a sign-in round trip.
export const pendingPlanKey = "pending-plan";
