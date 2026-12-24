// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// What an enumeration changed, on its page: what it found that was not
// known, what it did not see again, and the pages that answer differently,
// in words a person uses for them.
(function () {
  'use strict';

  const { h, get, num, plural, when, graphLink } = window.AmassApp;

  // the types a reader looks for first come first, whatever their number;
  // those not named here follow, by the name the model gives them
  const TYPES = [['FQDN', 'host name', 'host names'], ['IPAddress', 'IP address', 'IP addresses'], ['Service', 'open service', 'open services'],
    ['TLSCertificate', 'certificate', 'certificates'], ['Netblock', 'network', 'networks'], ['AutonomousSystem', 'autonomous system', 'autonomous systems'],
    ['Organization', 'organization', 'organizations'], ['DomainRecord', 'domain registration', 'domain registrations'], ['IPNetRecord', 'network registration', 'network registrations'],
    ['AutnumRecord', 'autonomous system registration', 'autonomous system registrations'], ['Account', 'account', 'accounts'], ['Person', 'person', 'people'],
    ['ContactRecord', 'contact record', 'contact records'], ['Product', 'product', 'products'], ['ProductRelease', 'product version', 'product versions'],
    ['File', 'file', 'files'], ['StreetAddress', 'street address', 'street addresses'], ['Phone', 'phone number', 'phone numbers'], ['URL', 'web page', 'web pages']];
  const words = (s) => s.replace(/_/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
  const named = (type, n) => {
    const t = TYPES.find((x) => x[0] === type);
    return t ? (n === 1 ? t[1] : t[2]) : words(type) + (n === 1 ? '' : 's');
  };
  const rank = (type) => {
    const i = TYPES.findIndex((x) => x[0] === type);
    return i < 0 ? TYPES.length : i;
  };
  const title = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  // what the relations are about, by what the model says they are for
  const ABOUT = { web: 'Pages and what they mention', network: 'Addresses, networks and open ports', dns: 'DNS records', financial: 'Money and awards',
    certificate: 'Certificates and the names on them', hierarchy: 'Names under names', product: 'Software in use', contact: 'Contacts', registration: 'Registrations',
    identity: 'Accounts and identities', corporate: 'Parent and subsidiary companies', location: 'Places', vulnerability: 'Vulnerabilities' };
  const about = (purpose) => ABOUT[purpose] || title(words(purpose));
  // a relation as a sentence says it, from its first asset to its second
  const SAYS = { node: 'has the name', dns_record: 'points to', port: 'answers on', account_id: 'has the account ID', verified_for: 'is verified for', recipient: 'was given to',
    san_dns_name: 'is valid for', common_name: 'is issued to', product_used: 'runs', organization: 'belongs to', registration: 'is registered in', subsidiary: 'is the parent of',
    announces: 'announces', shares_username: 'uses the same name as', account: 'has the account', website: 'has the website', certificate: 'shows the certificate',
    technical_contact: 'has the technical contact', admin_contact: 'has the administrative contact', registrant_contact: 'has the registrant contact',
    abuse_contact: 'has the abuse contact', fqdn: 'names', email: 'has the email address', phone: 'has the phone number', location: 'is at', url: 'has the page', id: 'has the ID' };
  const says = (t, purpose) => (t.label === 'contains' ? (purpose === 'web' ? 'mentions' : 'holds') : SAYS[t.label] || words(t.label));

  // label is an asset as a person would write it
  function label(type, text) {
    if (type === 'AutonomousSystem' && /^\d+$/.test(text)) return 'AS' + text;
    const service = /^(.*):(tcp|udp):(\d+)$/.exec(text);
    if (service) return service[1] + ' port ' + service[3] + (service[2] === 'udp' ? ' (UDP)' : '');
    // a contact record is named by the parts it has
    return text.replace(/^[\s,]+/, '').replace(/, (\w+) Contact Info$/, (_, role) => ', ' + role.toLowerCase() + ' contact') || text;
  }

  // the other pages name types, relations and assets the same way
  Object.assign(window.AmassApp, { named, title, about, label });

  // group is one line that opens to all it counts
  function group(name, count, hint, open) {
    const inside = h('div', { class: 'inside' });
    const d = h('details', { class: 'chg' }, h('summary', {}, h('span', { class: 'cn' }, num(count)), h('span', { class: 'ct' }, name), h('span', { class: 'ce' }, hint)), inside);
    d.addEventListener('toggle', () => { if (d.open && !inside.childNodes.length) inside.append(open()); });
    return d;
  }

  // hint names the first few, as far as a line holds them
  const hint = (labels) => labels.slice(0, 4).join(', ') + (labels.length > 4 ? '…' : '');

  function assets(groups, gone) {
    // host2 comes before host10, and 198.51.100.9 before 198.51.100.10
    const order = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
    groups.forEach((g) => g.items.sort((a, b) => order.compare(label(g.type, a.label), label(g.type, b.label))));
    return [...groups].sort((a, b) => rank(a.type) - rank(b.type) || b.count - a.count).map((g) => group(named(g.type, g.count), g.count,
      hint(g.items.slice(0, 5).map((x) => label(g.type, x.label))), () => {
        const list = h('ul', { class: gone ? 'gone' : '' }, g.items.map((x) => h('li', {}, graphLink(x.id, {}, label(g.type, x.label)),
          gone && x.last_seen ? h('span', { class: 'm' }, ' last seen ' + when(x.last_seen)) : null)));
        if (g.items.length < 12) return list;
        const find = h('input', { type: 'search', placeholder: 'Find in these ' + num(g.items.length), 'aria-label': 'Find in the ' + named(g.type, 2), oninput: () => {
          const text = find.value.trim().toLowerCase();
          [...list.children].forEach((li) => { li.hidden = !li.textContent.toLowerCase().includes(text); });
        } });
        return h('div', {}, find, list, g.count > g.items.length ? h('p', { class: 'm' }, 'The first ' + num(g.items.length) + ' of ' + num(g.count) + ' are listed. An export gives them all.') : null);
      }));
  }

  function relations(groups) {
    return groups.map((g) => group(about(g.purpose), g.count, '', () => h('div', {},
      h('table', { class: 'ties' }, h('tbody', {}, g.items.map((t) => h('tr', {}, h('td', {}, graphLink(t.from.id, {}, label('', t.from.label))),
        h('td', { class: 'm' }, says(t, g.purpose)), h('td', {}, graphLink(t.to.id, {}, label('', t.to.label))))))),
      g.count > g.items.length ? h('p', { class: 'm' }, num(g.items.length) + ' of ' + num(g.count) + ' are shown.') : null)));
  }

  function answers(list) {
    const none = (l) => (l && l.length ? l.join(', ') : 'none named');
    return h('table', { class: 'answers' }, h('thead', {}, h('tr', {}, h('th', {}, 'Page'), h('th', {}, 'What is different'))), h('tbody', {}, list.map((a) => h('tr', {}, h('td', {}, a.url),
      h('td', {}, [a.status ? 'Status ' + a.status.replace('->', 'became') : '', a.lost ? 'No longer sends ' + a.lost.join(', ') : '', a.gained ? 'Now sends ' + a.gained.join(', ') : '',
        a.software_before || a.software_after ? 'Software: ' + none(a.software_before) + ', now ' + none(a.software_after) : ''].filter(Boolean).map((s) => h('div', {}, s)))))));
  }

  const sum = (groups) => groups.reduce((n, g) => n + g.count, 0);
  const list = (parts) => (parts.length < 2 ? parts.join('') : parts.slice(0, -1).join(', ') + ' and ' + parts[parts.length - 1]);

  // sentence says in one or two sentences what happened
  function sentence(c) {
    const found = sum(c.new);
    const gone = sum(c.gone);
    if (!c.known && found) return 'This was the first enumeration of ' + c.target + ', so everything it found is new: ' + plural(found, 'asset') + most(c.new) + '.';
    if (!found && !gone && !c.answers.length) return 'It found nothing new, and everything known before was seen again.';
    const s = found ? 'It found ' + plural(found, 'new asset') + most(c.new) + '.' : 'It found nothing new.';
    return s + (gone ? ' ' + plural(gone, 'asset') + ' known before ' + (gone === 1 ? 'was' : 'were') + ' not seen again.' : ' Everything known before was seen again.');
  }
  function most(groups) {
    const top = [...groups].sort((a, b) => rank(a.type) - rank(b.type)).slice(0, 3).map((g) => num(g.count) + ' ' + named(g.type, g.count));
    return (groups.length > 3 ? ', among them ' : ': ') + list(top);
  }

  // changes is the section of a finished enumeration's page; it is worked
  // out after the page shows
  window.AmassApp.changes = (id) => {
    const box = h('div', { id: 'changes' }, h('p', { class: 'm' }, 'Working out what it changed…'));
    const part = (heading, note, ...content) => [h('h3', {}, heading), note ? h('p', { class: 'm' }, note) : null, ...content];
    get('run_changes', { id }).then((c) => {
      const ties = sum(c.relations);
      const lost = sum(c.gone_relations);
      box.replaceChildren(...[h('p', { class: 'lead' }, sentence(c)),
        c.owners.length ? h('p', { class: 'm' }, 'This covers everything that belongs to ' + list(c.owners) + '.') : null,
        c.partial ? h('p', { class: 'note warn' }, c.partial) : null,
        c.new.length ? part('New', '', assets(c.new, false)) : null,
        c.gone.length ? part('Not seen again', 'They may still be there: a source may have been silent, or a host may have been down.', assets(c.gone, true)) : null,
        c.answers.length ? part('Pages that answer differently', '', answers(c.answers)) : null,
        ties || lost ? h('details', { class: 'more' }, h('summary', {}, 'How they are connected'), h('p', { class: 'm' }, plural(ties, 'new relation') + ' between assets' +
          (lost ? ', and ' + num(lost) + ' not seen again' : '') + '.'), relations(c.relations), lost ? part('Not seen again', '', relations(c.gone_relations)) : null) : null].flat(3).filter(Boolean));
    }, (err) => box.replaceChildren(h('p', { class: 'error', role: 'alert' }, 'What it changed could not be worked out: ' + err.message)));
    return box;
  };
})();
