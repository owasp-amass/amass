// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Enumerations, New enumeration and Watches pages.
(function () {
  'use strict';

  const { h, get, tool, num, span, ago, when, ask, dashboard, decide, changes, graphLink, base, pages } = window.AmassApp;

  // progress is how much of a run's known work is done, in percent; the work
  // grows while a run finds more, so it is never shown as finished early
  const progress = (r) => (r.work_items_total ? Math.min(99, Math.floor(100 * r.work_items_completed / r.work_items_total)) : 0);
  const bar = (r) => h('div', { class: 'bar', role: 'progressbar', 'aria-label': 'Work done', 'aria-valuenow': progress(r), 'aria-valuemin': 0, 'aria-valuemax': 100 },
    h('i', { style: 'width:' + progress(r) + '%' }));

  // how is a run's mode and state in words
  const STATES = { running: 'running', finished: 'finished', stopped: 'stopped by a person', timed_out: 'timed out', failed: 'failed', lost: 'lost' };
  // a run started elsewhere can end for more reasons than a person
  const stateOf = (r) => (r.elsewhere && r.state === 'stopped' ? 'stopped' : STATES[r.state]);
  const early = (r) => ['timed_out', 'failed', 'lost'].includes(r.state);

  const figure = (n, what) => h('div', {}, h('b', {}, n), what);
  const newButton = () => h('button', { class: 'primary', onclick: () => { location.hash = '#/new'; } }, 'New enumeration');

  function runLink(r, current) {
    const state = r.state === 'running' ? h('span', { class: 'warn' }, 'Running') :
      h('span', { class: early(r) ? 'bad' : '' }, stateOf(r).replace(/^./, (c) => c.toUpperCase()));
    return h('a', { href: '#/runs/' + r.run_id, 'aria-current': r.run_id === current ? 'true' : null }, h('b', {}, r.target, r.also ? ' and ' + num(r.also.length) + ' more' : ''), h('br'),
      h('span', { class: 'm' }, state, ', ' + r.mode + ', ' + (r.state === 'running' ? progress(r) + '%' : when(r.ended_at || r.started_at))));
  }

  // startedBy says who let a run begin, from what was recorded: the client
  // that asked, the name a person gave, and how they approved it
  function startedBy(by) {
    const m = /^mcp:([^:(]+)(?::([^(]*))? \((.*)\)$/.exec(by);
    if (!m) return 'Approved by ' + by + '.';
    if (m[1] === 'web') return 'Started ' + (m[2] ? 'by ' + m[2].trim() + ' ' : '') + 'in the web interface.';
    return 'Asked for by the assistant ' + m[1].trim() + ', and approved by a person' + (m[3] === 'approval link' ? ' with a link' : '') + '.';
  }

  // why an entry is in a run's scope
  function reason(e) {
    if (e.named) return 'you named it';
    if (!e.expansion) return 'added while it runs';
    return 'added' + (e.org ? ' as ' + e.org + '’s' : '') + (e.signals && e.signals.length ? ': ' + e.signals[0] : '') + (e.confidence ? ', ' + e.confidence + ' of 100 sure' : '');
  }

  function scopeTable(scope, again) {
    const orgs = scope.counts.Organization || 0;
    const ips = scope.counts.IPAddress || 0;
    const rows = scope.entries.map((e) => h('tr', {}, h('td', {}, h('b', {}, (e.type === 'AutonomousSystem' ? 'AS' : '') + e.value)), h('td', { class: 'm' }, reason(e)),
      h('td', { class: 'n' }, e.expansion ? h('button', { class: 'link', onclick: async (ev) => {
        try {
          if (await decide(e.expansion, 'retract')) again();
        } catch (err) {
          ev.target.replaceWith(h('span', { class: 'error' }, err.message));
        }
      } }, 'Undo…') : null)));
    const waits = (scope.waiting || []).map((p) => h('tr', { class: 'waits' }, h('td', { colspan: 2 }, h('span', { class: 'warn' }, p.question)),
      h('td', { class: 'n' }, h('a', { href: '#/review/' + encodeURIComponent(p.id) }, 'Decide'))));
    return [h('table', { id: 'scope' }, h('tbody', {}, rows, waits)),
      orgs || ips ? h('p', { class: 'm' }, 'Also ' + [orgs ? num(orgs) + ' organizations' : '', ips ? num(ips) + ' addresses' : ''].filter(Boolean).join(' and ') + '.') : null];
  }

  // found is what a running enumeration stored first so far. It is counted
  // anew a few times a minute, not each time the page is drawn.
  let count = { id: '', at: 0, found: null };
  async function foundBy(id) {
    if (count.id !== id || Date.now() - count.at > 15000) {
      const found = await get('run_found', { id }).catch(() => null);
      count = { id, at: Date.now(), found: found || (count.id === id ? count.found : null) };
    }
    return count.found;
  }

  // skipped says how many data sources have no credentials, so no run asks
  // them; that changes only when some are added
  let without = null;
  async function skipped() {
    without = await get('sources').then((x) => x.sources.filter((s) => !s.from.length).length, () => without);
    return without;
  }

  async function runDetail(id, again) {
    const answer = (await tool('enumeration_status', { run_id: id })).result;
    const r = answer.run;
    const live = r.state === 'running';
    const [scope, found, keyless] = await Promise.all([live ? get('run_scope', { id }).catch(() => null) : null, live ? foundBy(id) : null, skipped()]);
    const act = r.activity || {};
    const pending = answer.pending_proposals ? answer.pending_proposals.total : 0;
    const ai = answer.applied_by_ai ? answer.applied_by_ai.total : 0;
    const silent = r.unanswered_sources || [];
    const target = r.plan.scope_value || r.plan.target.value;
    const stop = () => ask('Stop this enumeration?', target + ' is ' + progress({ work_items_completed: r.work_items_completed, work_items_total: r.work_items_total }) +
      '% done. What it found stays stored. The rest of its work is not done, and it cannot be continued.', 'Stop it',
    async () => { await tool('stop_enumeration', { run_id: id }); }).then((done) => done && again());
    return h('section', { id: 'run', 'data-state': r.state },
      h('div', { class: 'top' }, h('h1', {}, target), h('span', { class: 'm' }, r.plan.mode + (r.plan.expand ? ', expanding its scope' : '') + (r.plan.config_file ? ', with ' + r.plan.config_file : '') + ', started ' + when(r.started_at)),
        h('span', { class: 'gap' }), h('button', { id: 'toGraph', onclick: async () => {
          const hits = await get('search', { q: target }).catch(() => null) || [];
          const hit = hits.find((x) => x.label.toLowerCase() === target.toLowerCase()) || hits[0];
          location.href = base + (hit ? '#focus=' + encodeURIComponent(hit.id) : '');
        } }, 'Open in graph'), live && !r.elsewhere ? h('button', { class: 'stops', id: 'stop', onclick: stop }, 'Stop…') : null),
      live ? bar(r) : null,
      answer.ended_early ? h('p', { class: 'note bad' }, answer.ended_early) : null,
      answer.stalled ? h('p', { class: 'note warn' }, answer.stalled) : null,
      r.error && !answer.ended_early ? h('p', { class: 'note bad' }, r.error) : null,
      h('div', { class: 'figures' }, r.work_items_total ? figure(num(r.work_items_completed), 'of ' + num(r.work_items_total) + ' items') : null,
        found ? [figure(num(found.names), 'new host names'), figure(num(found.addresses) + (found.more ? '+' : ''), 'new addresses')] : null,
        act.documents_read ? figure(num(act.documents_read), 'documents read') : null,
        ai ? figure(num(ai), 'decided by the AI') : null,
        figure(span((live ? Date.now() : new Date(r.ended_at || r.last_progress_at)) - new Date(r.started_at)), live ? 'so far' : 'in all')),
      pending ? h('p', {}, h('a', { href: '#/review' }, num(pending) + (pending === 1 ? ' proposal waits' : ' proposals wait') + ' for you')) : null,
      h('div', { class: scope ? 'pair' : '' },
        scope ? h('div', {}, h('div', { class: 'sec' }, h('h2', {}, 'Scope')), scopeTable(scope, again)) : null,
        h('div', {}, h('div', { class: 'sec' }, h('h2', {}, 'Data sources')),
          silent.length ? h('p', {}, h('span', { class: 'bad' }, 'Gave no answer: '), silent.join(', ') + '. What ' + (silent.length === 1 ? 'it knows' : 'they know') + ' may be missing.') :
            h('p', { class: 'm' }, r.elsewhere ? 'Which sources gave no answer is said where it was started.' : 'Every source asked for host names has answered.'),
          keyless ? h('p', { class: 'm' }, num(keyless) + (keyless === 1 ? ' source has' : ' sources have') + ' no credentials, so enumerations skip ' + (keyless === 1 ? 'it' : 'them') + '. ', h('a', { href: '#/sources' }, 'Add them')) : null,
          found && found.latest.length ? [h('div', { class: 'sec' }, h('h2', {}, 'Latest finds')), h('table', { id: 'latest' }, h('tbody', {}, found.latest.map((n) => h('tr', {}, h('td', {}, graphLink(n.id, {}, n.name)), h('td', { class: 'n m' }, ago(n.stored_at))))))] : null,
          r.elsewhere ? h('p', { class: 'm', id: 'elsewhere' }, 'Started outside the web interface, such as with amass enum.' + (live ? ' Stop it where it was started.' : '')) : null,
          r.approved_by ? h('p', { class: 'm' }, startedBy(r.approved_by)) : null)),
      live ? null : [h('div', { class: 'sec' }, h('h2', {}, 'What it changed')), changes(id)]);
  }

  pages.runs = async (view, id) => {
    const now = await dashboard();
    if (!now.access.operator) {
      view.show(h('div', { class: 'top' }, h('h1', {}, 'Enumerations')), h('p', { class: 'note' }, now.access.reason));
      return;
    }
    let state = '';
    const draw = async () => {
      const runs = (await tool('enumeration_status')).result.runs;
      if (!view.live()) return;
      const current = id || (runs[0] && runs[0].run_id);
      const top = h('div', { class: 'top' }, h('h1', {}, 'Enumerations'), h('span', { class: 'gap' }), newButton());
      if (!runs.length) {
        view.show(top, h('p', { class: 'm' }, 'Nothing has been enumerated yet.'));
        return;
      }
      const list = h('nav', { 'aria-label': 'Enumerations' }, runs.map((r) => runLink(r, current)));
      const beside = h('div', { class: 'runs' }, list, h('p', { class: 'm' }, 'Reading the enumeration…'));
      // a finished run's changes take a while to work out
      if (!state) view.show(top, beside);
      const detail = await runDetail(current, () => draw().catch(view.fail));
      state = detail.dataset.state;
      beside.lastChild.replaceWith(detail);
      view.show(top, beside);
    };
    await draw();
    view.refresh(5000, async () => { if (state === 'running') await draw(); });
  };

  // ---- starting one ----

  pages.new = async (view, names) => {
    const now = await dashboard();
    if (!now.access.operator) {
      view.show(h('div', { class: 'top' }, h('h1', {}, 'New enumeration')), h('p', { class: 'note' }, now.access.reason));
      return;
    }
    const want = { mode: 'passive' };
    const target = h('input', { id: 'target', type: 'text', autocomplete: 'off', spellcheck: 'false', value: names || '', placeholder: 'example.com', 'aria-describedby': 'targetHint' });
    const plan = h('div', { class: 'plan empty', id: 'plan', 'aria-live': 'polite' });
    const tick = (key, name, hint) => {
      const box = h('input', { type: 'checkbox', id: 'opt-' + key, onchange: () => { want[key] = box.checked; review(); } });
      return h('label', { class: 'tick' }, box, h('span', {}, name), h('span', { class: 'm' }, hint));
    };
    const activeOnly = h('div', { hidden: true }, tick('alterations', 'Try variations of found names', 'dev-, -2, staging and the like'),
      tick('brute_force', 'Guess names from a word list', 'Many more DNS queries'));
    const modes = ['passive', 'active'].map((m) => h('button', { id: 'mode-' + m, 'aria-pressed': String(m === want.mode), onclick: () => {
      want.mode = m;
      modes.forEach((b) => b.setAttribute('aria-pressed', String(b.id === 'mode-' + m)));
      activeOnly.hidden = m !== 'active';
      review();
    } }, m === 'passive' ? 'Passive' : 'Active'));
    const hours = h('input', { type: 'number', id: 'hours', min: 6, max: 2160, value: 24, 'aria-label': 'Hours between enumerations', disabled: true, onchange: () => review() });
    const repeat = h('input', { type: 'checkbox', id: 'repeat', onchange: () => { hours.disabled = !repeat.checked; review(); } });

    const saved = await get('config_files').then((x) => x.files, () => []);
    const config = h('select', { id: 'configFile', onchange: () => review() }, saved.map((f) => h('option', { value: f.in_use ? '' : f.name }, f.name + (f.in_use ? ' (in use)' : ''))));

    const args = () => {
      const [first, ...also] = target.value.split(/[\s,]+/).filter(Boolean);
      const a = { target: first, mode: want.mode, expand: !!want.expand };
      if (also.length) a.also = also;
      if (config.value) a.config_file = config.value;
      if (want.mode === 'active') Object.assign(a, { alterations: !!want.alterations, brute_force: !!want.brute_force });
      return a;
    };

    // review asks the server what the enumeration would do, and shows the
    // question that starting it asks; only what was shown can be confirmed
    let asked = 0;
    let waiting = 0;
    function review() {
      const mine = ++asked;
      clearTimeout(waiting);
      if (!args().target) {
        plan.className = 'plan empty';
        plan.replaceChildren(h('p', { class: 'm' }, 'Name a target to see what an enumeration of it would do.'));
        return;
      }
      const go = plan.querySelector('#start');
      if (go) go.disabled = true;
      waiting = setTimeout(async () => {
        try {
          const a = args();
          const p = (await tool('plan_enumeration', a)).result.plan;
          const starts = { ...a, plan_id: p.id };
          const name = repeat.checked ? 'watch_target' : 'start_enumeration';
          if (repeat.checked) starts.every_hours = Number(hours.value);
          const q = await tool(name, starts);
          if (mine === asked && view.live()) showPlan(p, q, name, starts);
        } catch (err) {
          if (mine !== asked) return;
          plan.className = 'plan empty';
          plan.replaceChildren(h('p', { class: 'error', role: 'alert' }, err.message));
        }
      }, 350);
    }

    function showPlan(p, q, name, starts) {
      const active = p.mode === 'active';
      const [title, ...rest] = q.question.split('\n\n');
      const says = rest.join(' ').split(/(?<=\.)\s+/).filter(Boolean);
      const sure = h('input', { type: 'checkbox', id: 'authorized', onchange: () => { start.disabled = !sure.checked; } });
      const fail = h('p', { class: 'error', role: 'alert', hidden: true });
      const start = h('button', { id: 'start', class: 'primary', disabled: active, onclick: async () => {
        start.disabled = true;
        fail.hidden = true;
        try {
          const out = await tool(name, starts, q.confirm);
          if (!out.result) throw new Error('What it would do has changed since you were shown it. Read it again.');
          location.hash = out.result.run ? '#/runs/' + out.result.run.id : '#/watches';
        } catch (err) {
          fail.textContent = err.message;
          fail.hidden = false;
          review();
        }
      } }, 'Confirm and start');
      plan.className = 'plan';
      plan.replaceChildren(h('h2', {}, title), h('ul', {}, says.map((s) => h('li', { class: active && /probe|connect|transfer|authorized/i.test(s) ? 'warn' : '' }, s))),
        h('div', { class: 'go' }, active ? h('label', { class: 'tick' }, sure, h('b', {}, 'I am authorized to test ' + p.scope_value + (p.also ? ' and the others named' : ''))) : null,
          h('div', { class: 'acts' }, start, h('button', { onclick: () => { location.hash = '#/runs'; } }, 'Cancel')), fail));
    }

    target.addEventListener('input', review);
    view.show(h('div', { class: 'top' }, h('h1', {}, 'New enumeration')), h('div', { class: 'plan-page' }, h('div', {},
      h('div', { class: 'field' }, h('label', { for: 'target' }, 'What to enumerate'), target,
        h('div', { class: 'm', id: 'targetHint' }, 'A domain, an IP address, a network or an AS number. Put a space between several.')),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'How'), h('div', { class: 'segmented', role: 'group', 'aria-label': 'How' }, modes),
        h('div', { class: 'm' }, 'Passive asks data sources only. Active also connects to the target’s hosts.')),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Also'), tick('expand', 'Expand the scope', 'Follow the domains and networks that prove to be theirs'), activeOnly,
        h('label', { class: 'tick' }, repeat, h('span', {}, 'Repeat it every ', hours, ' hours'), h('span', { class: 'm' }, 'As a watch, until you stop it'))),
      saved.length > 1 ? h('div', { class: 'field' }, h('label', { for: 'configFile' }, 'Configuration file'), config, h('div', { class: 'm' }, 'Its scope is not used: the target is what you name above. ', h('a', { href: '#/settings' }, 'Settings'))) : null), plan));
    review();
    target.focus();
  };

  // ---- watches ----

  pages.watches = async (view) => {
    const now = await dashboard();
    const top = h('div', { class: 'top' }, h('h1', {}, 'Watches'), h('span', { class: 'gap' }), now.access.operator ? newButton() : null);
    if (!now.access.operator) {
      view.show(top, h('p', { class: 'note' }, now.access.reason));
      return;
    }
    const draw = async () => {
      const list = (await tool('list_watches')).result.watches || [];
      const stop = (w) => () => ask('Stop this watch?', w.plan.scope_value + ' is no longer enumerated every ' + hoursOf(w) + ' hours. An enumeration it has started finishes.', 'Stop it',
        async () => { await tool('stop_watch', { watch_id: w.id }); }).then((done) => done && draw().catch(view.fail));
      view.show(top, list.length ? h('table', { id: 'watches' }, h('thead', {}, h('tr', {}, h('th', {}, 'Target'), h('th', {}, 'How often'), h('th', {}, 'Next'), h('th', {}, 'Last'), h('th', {}))),
        h('tbody', {}, list.map((w) => h('tr', {}, h('td', {}, h('b', {}, w.plan.scope_value), h('br'), h('span', { class: 'm' }, w.plan.mode + (w.plan.expand ? ', expanding its scope' : ''))),
          h('td', {}, 'every ' + hoursOf(w) + ' h'), h('td', {}, when(w.next_run_at)),
          h('td', {}, w.last_run_id ? h('a', { href: '#/runs/' + w.last_run_id }, ago(w.last_run_at)) : 'not yet', w.last_error ? h('div', { class: 'bad' }, w.last_error) : null,
),
          h('td', { class: 'n' }, h('button', { class: 'stops', onclick: stop(w) }, 'Stop…')))))) :
        h('p', { class: 'm' }, 'No target is watched. Tick Repeat it in a new enumeration to watch one.'));
    };
    // the interval is in nanoseconds, as Go writes a duration
    const hoursOf = (w) => num(Math.round(w.interval / 3.6e12));
    await draw();
    view.refresh(30000, draw);
  };

  Object.assign(window.AmassApp, { bar, progress, STATES, early });
})();
