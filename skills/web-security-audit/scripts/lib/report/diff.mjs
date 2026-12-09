// Compare two audit results of the same site.

const ACTIONABLE = new Set(['issue', 'risk', 'recommendation']);
const RANK = { P1: 3, P2: 2, P3: 1 };

const brief = (f) => ({ status: f.status, severity: f.severity, priority: f.priority, variant: f.variant, params: f.params });

/**
 * @returns {{previousAt: string, currentAt: string, new: object[], resolved: object[], changed: object[],
 *   unchangedActionable: number, facts: object[], hasChanges: boolean}}
 * Each entry keeps both versions of the finding so reports can describe them in any language.
 */
export function diffResults(previous, current) {
  const before = new Map((previous.findings ?? []).map((f) => [f.id, f]));
  const out = {
    previousAt: previous.finishedAt ?? previous.startedAt,
    currentAt: current.finishedAt ?? current.startedAt,
    new: [],
    resolved: [],
    changed: [],
    unchangedActionable: 0,
    facts: [],
  };
  for (const now of current.findings ?? []) {
    const was = before.get(now.id);
    const wasActionable = Boolean(was && ACTIONABLE.has(was.status));
    const isActionable = ACTIONABLE.has(now.status);
    if (isActionable && !wasActionable) {
      // An item that could not be verified last time is not "new" evidence of regression,
      // but it is new to the reader, so it is listed with its previous state.
      out.new.push({ id: now.id, category: now.category, to: brief(now), from: was ? brief(was) : null });
    } else if (!isActionable && wasActionable) {
      if (now.status === 'unverified') {
        out.changed.push({ id: now.id, category: now.category, from: brief(was), to: brief(now), direction: 'unverified' });
      } else {
        out.resolved.push({ id: now.id, category: now.category, from: brief(was), to: brief(now) });
      }
    } else if (isActionable && wasActionable) {
      if (was.status === now.status && was.severity === now.severity && was.variant === now.variant) {
        out.unchangedActionable += 1;
      } else {
        const delta = (RANK[now.priority] ?? 0) - (RANK[was.priority] ?? 0);
        out.changed.push({ id: now.id, category: now.category, from: brief(was), to: brief(now), direction: delta > 0 ? 'worse' : delta < 0 ? 'better' : 'different' });
      }
    }
  }
  const prevFacts = previous.facts ?? {};
  const currFacts = current.facts ?? {};
  for (const key of [...new Set([...Object.keys(prevFacts), ...Object.keys(currFacts)])].sort()) {
    if (prevFacts[key] !== currFacts[key]) out.facts.push({ key, before: prevFacts[key] ?? null, after: currFacts[key] ?? null });
  }
  out.hasChanges = out.new.length + out.resolved.length + out.changed.length + out.facts.length > 0;
  return out;
}
