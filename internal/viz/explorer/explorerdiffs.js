// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The differences amass reconcile -o wrote (JSON Lines, a JSON array or
// CSV), read in the page from a file the user opens: explorer.js hands the
// file's text here and draws what comes back in the Reconcile window. The
// file is sent nowhere and kept nowhere.
(function () {
  'use strict';

  const SCHEMA = 'amass.difference/1';

  // GROUPS are the kinds of difference, in the order the window lists them,
  // each with its heading.
  const GROUPS = [
    ['unknown_to_inventory', 'Amass holds, the inventory does not list'],
    ['disagreement', 'Both hold, and they disagree'],
    ['not_seen', 'The inventory lists, Amass has not seen'],
  ];

  // REASONS say why, in a few words.
  const REASONS = {
    never: 'never seen by Amass',
    not_since: 'not seen lately',
    addresses_differ: 'its addresses differ',
    retired_but_seen: 'retired in the inventory, still seen',
    owner_differs: 'it belongs to someone else',
    version_differs: 'its version differs',
    expiry_differs: 'its expiry differs',
    dangling_address: 'names point at it, and the cloud account does not hold it',
  };

  // csvRows splits CSV text into rows of fields: quoted fields may hold
  // commas, quotes (doubled) and line breaks.
  function csvRows(text) {
    const rows = [];
    let row = [];
    let field = '';
    let quoted = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (quoted) {
        if (c === '"' && text[i + 1] === '"') {
          field += '"';
          i++;
        } else if (c === '"') {
          quoted = false;
        } else {
          field += c;
        }
      } else if (c === '"' && field === '') {
        quoted = true;
      } else if (c === ',') {
        row.push(field);
        field = '';
      } else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
      } else {
        field += c;
      }
    }
    if (field !== '' || row.length) {
      row.push(field);
      rows.push(row);
    }
    return rows.filter((r) => r.length > 1 || r[0] !== '');
  }

  // fromCSV reads rows with a header row naming the columns; a file written
  // with -columns may hold only some of them.
  function fromCSV(text) {
    const rows = csvRows(text);
    if (!rows.length) return [];
    const head = rows[0].map((h) => h.trim().toLowerCase());
    if (!head.includes('difference') || !head.includes('asset')) {
      throw new Error('its first row does not name the difference and asset columns');
    }
    return rows.slice(1).map((r) => {
      const o = {};
      head.forEach((h, i) => { o[h] = r[i] === undefined ? '' : r[i]; });
      o.row = parseInt(o.row, 10) || 0;
      o.approximate = o.approximate === 'true';
      return o;
    });
  }

  // parse reads a file's text: records are the differences in it; skipped
  // counts the lines that could not be read, and other the records that are
  // not differences (another export's file).
  function parse(text) {
    const t = String(text || '').replace(/^﻿/, '').trim();
    let raw = [];
    let skipped = 0;
    if (!t) return { records: [], skipped: 0, other: 0 };
    if (t[0] === '[') {
      raw = JSON.parse(t);
      if (!Array.isArray(raw)) throw new Error('it is not a list of differences');
    } else if (t[0] === '{') {
      t.split(/\r?\n/).forEach((line) => {
        if (!line.trim()) return;
        try {
          raw.push(JSON.parse(line));
        } catch (err) {
          skipped++;
        }
      });
    } else {
      raw = fromCSV(t);
    }
    const records = [];
    let other = 0;
    let otherSchema = '';
    raw.forEach((r) => {
      if (!r || typeof r !== 'object') {
        skipped++;
        return;
      }
      if ((r.schema && r.schema !== SCHEMA) || !GROUPS.some(([g]) => g === r.difference) || !r.asset) {
        other++;
        if (r.schema && r.schema !== SCHEMA) otherSchema = r.schema;
        return;
      }
      records.push({
        difference: r.difference, reason: r.reason || '', kind: r.kind || '', asset: String(r.asset),
        assetType: r.asset_type || '', assetID: r.asset_id ? String(r.asset_id) : '', row: r.row || 0,
        inventory: r.inventory || '', amass: r.amass || '', lastSeen: r.last_seen || '',
        approximate: r.approximate === true, subject: r.subject || '', subjectType: r.subject_type || '',
      });
    });
    return { records, skipped, other, otherSchema };
  }

  // groups puts the records under their headings, in the window's order;
  // a kind of difference the file does not hold is left out.
  function groups(records) {
    return GROUPS.map(([key, heading]) => ({ key, heading, records: records.filter((r) => r.difference === key) }))
      .filter((g) => g.records.length);
  }

  // why says, in a line, what the inventory and Amass each hold.
  function why(r) {
    const parts = [];
    if (r.reason) parts.push(REASONS[r.reason] || r.reason.replace(/_/g, ' '));
    if (r.difference === 'disagreement' && (r.inventory || r.amass)) {
      parts.push('inventory: ' + (r.inventory || '—') + ', Amass: ' + (r.amass || '—'));
    }
    if (r.reason === 'not_since' && r.lastSeen) parts.push('last seen ' + r.lastSeen.slice(0, 10));
    if (r.row) parts.push('row ' + r.row);
    if (r.approximate) parts.push('matched by name, which can be wrong');
    return parts.join(' · ');
  }

  window.AmassDiffs = { parse, groups, why, SCHEMA };
})();
