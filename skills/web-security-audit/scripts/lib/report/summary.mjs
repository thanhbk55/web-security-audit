// Summary statistics over findings. Deliberately no letter grade or score:
// a single number invites the reading "A = secure", which an external
// configuration check cannot support.

const STATUS_KEYS = ['issue', 'risk', 'recommendation', 'unverified', 'info', 'pass', 'not_applicable'];
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
const STATUS_RANK = { issue: 3, risk: 2, recommendation: 1 };
const PRIORITY_RANK = { P1: 3, P2: 2, P3: 1 };

/** Order findings so the most important action comes first. */
export function byImportance(a, b) {
  return (
    (PRIORITY_RANK[b.priority] ?? 0) - (PRIORITY_RANK[a.priority] ?? 0) ||
    (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
    (STATUS_RANK[b.status] ?? 0) - (STATUS_RANK[a.status] ?? 0) ||
    a.id.localeCompare(b.id)
  );
}

const emptyCounts = () => Object.fromEntries(STATUS_KEYS.map((k) => [k, 0]));

export function summarize(findings, evidence = {}) {
  const counts = emptyCounts();
  const categories = {};
  const priorities = { P1: 0, P2: 0, P3: 0 };
  for (const f of findings) {
    counts[f.status] += 1;
    (categories[f.category] ??= emptyCounts())[f.status] += 1;
    if (f.priority) priorities[f.priority] += 1;
  }
  const actionable = findings.filter((f) => f.priority).sort(byImportance);

  // "incomplete": the site itself could not be examined, so absence of
  // findings must not be read as a clean result.
  const siteUnreachable = !evidence.tls?.reachable && !(evidence.http?.https?.status > 0);
  let overall;
  if (priorities.P1 > 0) overall = 'action_required';
  else if (siteUnreachable) overall = 'incomplete';
  else if (priorities.P2 > 0) overall = 'attention_recommended';
  else if (priorities.P3 > 0) overall = 'minor_improvements';
  else overall = 'no_issues_found';

  const limitations = [];
  if (siteUnreachable) limitations.push('site_unreachable');
  if (evidence.http?.https?.challenge) limitations.push('bot_challenge');
  else if (evidence.http?.https?.status >= 400) limitations.push('error_status');
  if (evidence.http?.https?.offHost) limitations.push('redirects_off_host');
  if (evidence.scope?.sharedPlatform) limitations.push('shared_platform');
  if (evidence.http?.https?.truncated) limitations.push('page_truncated');
  if (evidence.collectorErrors?.length) limitations.push('collector_error');

  return {
    overall,
    counts,
    priorities,
    categories,
    checksRun: findings.length,
    topPriorities: actionable.slice(0, 5).map((f) => f.id),
    limitations,
  };
}
