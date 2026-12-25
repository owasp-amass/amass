// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Why a proposal was made, in plain words: what it means, the clues it
// rests on and when they mislead, what is known about the asset and what a
// decision does. The Review and Home pages and the graph show it.
(function () {
  'use strict';

  const { h } = window.AmassApp;

  const COUNTS = { strong: ['Strong clue', 'good'], supporting: ['Weak clue', 'warn'], negative: ['Speaks against it', 'bad'] };
  const KINDS = { FQDN: 'host name', IPAddress: 'IP address', Netblock: 'network', AutonomousSystem: 'network operator number', Organization: 'organization',
    Person: 'person', Location: 'address', URL: 'web page', Account: 'account' };

  // ASKS is each kind of proposal as a short word, and what a list of the
  // kinds calls it
  const ASKS = { ownership: 'Who it belongs to', merge: 'Same organization?', identity: 'Wrong company details', person_named: 'Stored as an organization',
    org_named: 'Stored as a person', relation: 'Link', name_kind: 'Person or organization?', account: 'Online account', scope_expansion: 'Part of the organization?',
    org_fit: 'How two organizations relate' };
  const asks = (kind) => ASKS[kind] || kind.replace(/_/g, ' ');

  const section = (title, ...inside) => h('section', {}, h('h4', {}, title), ...inside);
  const facts = (rows) => h('dl', {}, rows.filter(([, v]) => v).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

  function clue(c) {
    const [word, look] = COUNTS[c.strength] || [];
    return h('li', { class: look }, word ? h('b', {}, word) : null, h('span', {}, c.says), c.doubt ? h('div', { class: 'doubt' }, 'Keep in mind: ' + c.doubt) : null);
  }

  // known is what the database holds about one asset
  function known(a) {
    const linked = (a.linked || []).map((n) => n.label + ' (' + (KINDS[n.type] || n.type) + ')');
    return section('What is known about ' + a.label, facts([
      ['Belongs to', (a.owners || []).join(', ') || (a.type === 'Organization' ? '' : 'Not recorded. ' + (a.missing || ''))],
      ['Hosted or run by', (a.hosts || []).join(', ')],
      ['Linked to', linked.join(', ') + (linked.length && a.more ? ', and more' : '')],
      ['Found by', (a.sources || []).slice(0, 5).join(', ') + ((a.sources || []).length > 5 ? ' and ' + (a.sources.length - 5) + ' more' : '')]]));
  }

  function strength(s) {
    return h('div', { class: 'strength' }, h('span', {}, 'Together the evidence is ', h('b', {}, s.word), ' (' + s.score + ' of 100)'),
      h('span', { class: 'meter ' + s.word, role: 'img', 'aria-label': s.score + ' of 100' }, h('i', { style: 'width:' + Math.min(100, s.score) + '%' })));
  }

  // record is the proposal as the command line lists it, for who wants
  // every ID
  const record = (text, open) => h('details', { class: 'record', open }, h('summary', {}, 'The full record'), h('pre', { class: 'proposal' }, text));

  function why(d) {
    const p = d.plain;
    if (!p) return h('div', { class: 'why' }, record(d.text, true));
    const a = p.advice;
    return h('div', { class: 'why' }, h('p', { class: 'means' }, p.means),
      p.clues && p.clues.length ? section('Why Amass thinks so', h('ul', {}, p.clues.map(clue)), p.strength ? strength(p.strength) : null) : null,
      a ? section('What the AI model says', h('p', {}, 'It ' + a.says + (a.confidence ? ', and is ' + a.confidence + '% sure' : '') + '.' + (a.reason ? ' ' + a.reason : '')),
        a.model ? h('p', { class: 'doubt' }, 'Asked: ' + a.model) : null) : null,
      !p.answers && p.notes && p.notes.length ? section('Before you decide', p.notes.map((n) => h('p', {}, n))) : null,
      (d.assets || []).map(known),
      p.answers ? null : section('What your decision does', facts([['Approve', p.approve], ['Reject', p.reject]])),
      d.text ? record(d.text) : null);
  }

  // effect is what a decision does, in plain words; as is the answer it
  // gives, when it chooses one
  function effect(d, decision, as) {
    if (!d || !d.plain) return '';
    const given = decision === 'approve' && as && (d.plain.answers || []).find((a) => a.as === as);
    return given ? given.does : d.plain[decision] || '';
  }

  Object.assign(window.AmassApp, { why, record, effect, asks });
})();
