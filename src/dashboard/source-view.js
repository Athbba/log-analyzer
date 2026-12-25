// The page of one source: everything a run holds about an address, whatever
// the filters of the list it was opened from.

import { stamp } from '../report.js';
import { href, html } from './html.js';
import { SEVERITIES } from './queries.js';
import { badge, EMPTY_FILTERS, evidenceBlock, filterQuery, incidentRows, layout, num, plural, removedLines, span, timeline } from './views.js';

/** @typedef {import('./html.js').Html} Html */
/** @typedef {import('./queries.js').Filters} Filters */
/** @typedef {import('./views.js').RunSummary} RunSummary */
/** @typedef {ReturnType<typeof import('./source-queries.js').sourceDetail>} SourceDetail */

/** How much of a list is shown, e.g. "First 50 of 130 accounts". @param {number} shown @param {number} count @param {string} word */
const listed = (shown, count, word) => shown < count ? `First ${num(shown)} of ${plural(count, word)}` : plural(count, word);
/** @param {string[]} names @param {boolean} more */
const nameList = (names, more) => `${names.join(', ')}${more ? ' and others' : ''}`;

/** @param {{ id: string, title: string, count?: string, note?: string, body: Html }} panel */
const panel = ({ id, title, count = '', note, body }) => html`<section class="incidents source-panel" aria-labelledby="${id}"><div class="panel-head"><h2 id="${id}">${title}</h2><span class="result-scope">${count}</span></div>${note ? html`<p class="panel-note">${note}</p>` : ''}${body}</section>`;

/** @param {SourceDetail} detail */
function failedText({ failures, failedAccountCount: tried, missingCount }) {
  if (failures === 0) return 'None';
  const missing = missingCount === 0 ? '' : tried === 1 ? ', which doesn\'t exist'
    : missingCount === tried ? ', none of which exist'
      : `, ${num(missingCount)} of which ${missingCount === 1 ? 'doesn\'t' : 'don\'t'} exist`;
  return `${num(failures)} at ${plural(tried, 'account')}${missing}`;
}

/** @param {SourceDetail} detail */
function loginText({ loginCount, accounts }) {
  if (loginCount === 0) return 'None';
  const users = accounts.filter((a) => a.logins > 0).map((a) => a.user);
  return `${num(loginCount)}, as ${nameList(users.slice(0, 5), users.length > 5)}`;
}

/** @param {SourceDetail & { run: RunSummary, filters?: Filters, marks?: Map<number, number[]> }} data */
export function sourcePage({ run, filters = EMPTY_FILTERS, marks = new Map(), ...detail }) {
  const { source, first, last, hosts, moreHosts, addresses, moreAddresses, accounts, accountCount, logins, loginCount, incidents, incidentCount, related, relatedCount, lines, lineCount, trace } = detail;
  const worst = SEVERITIES.find((s) => incidents.some((i) => i.severity === s));
  const isNetwork = source.includes('/');
  const removed = removedLines(run);
  const body = html`<main id="main" class="incident"><nav class="back" aria-label="Breadcrumb"><a href="${href('/', filterQuery(run.id, filters))}">Incidents · ${run.source}</a></nav>
<header class="incident-head"><h1>${source}</h1><div class="incident-state">${worst ? badge(worst) : html`<span class="state-label">No incidents</span>`}</div>
<div class="detail-meta"><span>${first === null || last === null ? 'Times unavailable' : span(first, last)}</span><span>Everything in this run, filters aside</span><span>SERVER LOCAL</span></div></header>
<section class="case-facts" aria-label="Address summary">${removed > 0 ? html`<p class="facts-scope">${num(removed)} older lines were removed from this run to save space, and aren't counted here.</p>` : ''}<dl>
<div><dt>Failed logins</dt>
<dd>${failedText(detail)}</dd></div>
<div><dt>Logins</dt>
<dd>${loginText(detail)}</dd></div>
${hosts.length ? html`<div><dt>Servers</dt>
<dd>${nameList(hosts, moreHosts)}</dd></div>` : ''}
${isNetwork && addresses.length ? html`<div><dt>Addresses</dt>
<dd>${nameList(addresses, moreAddresses)}</dd></div>` : ''}
</dl></section>
${first === null || last === null || first === last ? '' : timeline({ run: run.id, first, last, trace, incidents, marks, filters, logins })}
${logins.length ? panel({
    id: 'logins-heading', title: 'Logins', count: listed(logins.length, loginCount, 'login'),
    body: html`<div class="table-scroll"><table class="data-table"><thead><tr><th scope="col">Account</th><th scope="col">Method</th><th scope="col">Server</th><th scope="col" class="numeric">Time</th></tr></thead><tbody>${logins.map((l) => html`<tr><th scope="row">${l.user}</th><td>${l.method}</td><td>${l.host}</td><td class="numeric">${stamp(l.time)}</td></tr>`)}</tbody></table></div>`,
  }) : ''}
${panel({
    id: 'incidents-heading', title: 'Incidents from this address', count: listed(incidents.length, incidentCount, 'incident'),
    body: incidents.length ? incidentRows(run.id, incidents, filters) : html`<div class="empty"><h3>No rule reported this address on its own.</h3><p>That does not establish that it is safe.</p></div>`,
  })}
${related.length ? panel({
    id: 'related-heading', title: 'Other incidents that involve it', count: listed(related.length, relatedCount, 'incident'),
    note: 'Attacks it took part in, changes made while it was logged in, and logins that followed its break-in.',
    body: incidentRows(run.id, related, filters),
  }) : ''}
${accounts.length ? panel({
    id: 'accounts-heading', title: 'Accounts it tried or used', count: listed(accounts.length, accountCount, 'account'),
    body: html`<div class="table-scroll"><table class="data-table"><thead><tr><th scope="col">Account</th><th scope="col" class="numeric">Failed</th><th scope="col" class="numeric">Logins</th><th scope="col" class="numeric">First and last</th></tr></thead><tbody>${accounts.map((a) => html`<tr><th scope="row">${a.user}${a.missing ? html`<span class="account-note">Doesn't exist</span>` : ''}</th><td class="numeric">${num(a.failures)}</td><td class="numeric${a.logins > 0 ? ' logged-in' : ''}">${num(a.logins)}</td><td class="numeric when">${stamp(a.first)}<span class="range-end-time">${stamp(a.last)}</span></td></tr>`)}</tbody></table></div>`,
  }) : ''}
<div class="findings-title"><h2>Log lines</h2><span>In log order</span></div>
${lines.length ? evidenceBlock({ id: 'source', lines, count: lineCount, more: lineCount > lines.length, open: true, about: source, copy: 'Copy raw log lines from this address' }) : html`<p class="detail">No stored log lines from this address.</p>`}</main>`;
  return layout({ title: `${source}: everything in ${run.source}`, body });
}
