// Report templates: different documents rendered from the same audit result.
//
// A template only chooses which sections to show and how much detail to give.
// It never changes a finding's classification, and every template carries the
// scope-and-limitations section and the disclaimer.
//
//   full       everything: summary, priorities, changes, evidence, passed checks
//   executive  a short document for a decision-maker: status, what needs attention, why
//   checklist  a worksheet for whoever makes the changes: tasks by priority with fix steps
//   periodic   a recurring (e.g. monthly) report: what changed, dates to watch, open items

export const TEMPLATES = {
  full: { file: 'report', title: 'reportTitle' },
  executive: { file: 'executive', title: 'executiveTitle' },
  checklist: { file: 'checklist', title: 'checklistTitle' },
  periodic: { file: 'periodic', title: 'periodicTitle' },
};

export const TEMPLATE_NAMES = Object.keys(TEMPLATES);

export const templateName = (value) => (Object.hasOwn(TEMPLATES, value) ? value : 'full');

/** File name for one rendered report, e.g. "report.ja.html" or "checklist.en.md". */
export function reportFileName(template, lang, extension) {
  return `${TEMPLATES[templateName(template)].file}.${lang}.${extension}`;
}
