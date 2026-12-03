// Deep links from approval notifications: /ui/?plan=<id> opens that plan
// in the approval center. Pure functions, also loaded by the Node unit test.
"use strict";

const planIDPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// planFromSearch returns the plan ID of a location.search string, or ""
// when it is missing or not a UUID (nothing else is ever sent to the API).
function planFromSearch(search) {
  let id = "";
  try {
    id = new URLSearchParams(search || "").get("plan") || "";
  } catch (_) {
    return "";
  }
  id = id.trim();
  return planIDPattern.test(id) ? id.toLowerCase() : "";
}

// searchWithoutPlan drops the plan parameter once it has been handled, so
// a reload does not reopen it; other parameters are kept.
function searchWithoutPlan(search) {
  const params = new URLSearchParams(search || "");
  params.delete("plan");
  const rest = params.toString();
  return rest ? "?" + rest : "";
}

if (typeof module !== "undefined") module.exports = { planFromSearch, searchWithoutPlan };
