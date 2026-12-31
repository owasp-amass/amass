// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The explorer's charts, drawn with Apache ECharts in the colour scheme of
// the page: the numbers the lenses find (the same amass lens chart and the
// chart tool draw as pictures), where a subject's names are hosted as a
// flow, and when the drawn assets were first stored. explorer.js asks the
// server for the numbers and hands them here. It loads after ECharts.
//
// Every mark that stands for stored assets carries their IDs (ids): a click
// on it, or on its row's label, hands them to opts.onPick with a label for
// what was clicked, and mark(ids) lights the marks that hold those assets.
(function () {
  'use strict';

  // ROLES are the colours a chart names by role, in each scheme, as the
  // pictures of internal/chart colour them.
  const ROLES = {
    dark: { accent: '#38bdf8', good: '#34d399', warn: '#fbbf24', bad: '#f43f5e', muted: '#5b7fa8' },
    graphite: { accent: '#f5b84a', good: '#4ade80', warn: '#fb923c', bad: '#f43f5e', muted: '#7a808a' },
    light: { accent: '#2563eb', good: '#059669', warn: '#d97706', bad: '#dc2626', muted: '#94a3b8' },
  };

  // LAYERS are the columns of the hosting flow, from the networks down.
  const LAYERS = ['network', 'autonomous_system', 'provider'];
  const LAYER_NAMES = { network: 'networks', autonomous_system: 'autonomous systems',
    provider: 'hosting parties' };
  // FLOW_NODES bounds the nodes of one column of the flow; the rest are one
  // node, "other".
  const FLOW_NODES = 18;

  function create(box, opts) {
    let chart = window.echarts.init(box, null, { renderer: 'canvas' });
    let theme = opts.theme;
    // where is, for each asset, the marks (series and data index) that hold
    // it; axisIds the assets of each row's or column's label; lit the marks
    // mark() lights
    const where = new Map();
    const axisIds = new Map();
    let lit = [];

    // item is a mark's data, with the assets it stands for and what a
    // click on it is called; note records where they are
    function item(data, ids, pick, seriesIndex, dataIndex) {
      ids = (ids || []).filter(Boolean);
      ids.forEach((id) => {
        if (!where.has(id)) where.set(id, []);
        where.get(id).push({ seriesIndex, dataIndex });
      });
      return Object.assign(data, { ids, pick });
    }

    // axis records the assets of a row's or a column's label
    function axis(label, ids) {
      const have = axisIds.get(label) || [];
      axisIds.set(label, [...new Set(have.concat((ids || []).filter(Boolean)))]);
    }

    function colors() {
      return ROLES[theme] || ROLES.dark;
    }

    // base is what every chart shares: the page's text, lines and tooltip
    function base(t) {
      return {
        backgroundColor: 'transparent',
        textStyle: { color: t.text, fontFamily: 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif' },
        title: { left: 12, top: 8, textStyle: { color: t.text, fontSize: 14, fontWeight: 600 },
          subtextStyle: { color: t.muted, fontSize: 11 } },
        tooltip: { backgroundColor: t.pill, borderColor: t.pillBorder, textStyle: { color: t.text, fontSize: 12 },
          extraCssText: 'border-radius:10px;box-shadow:0 6px 20px rgba(0,0,0,.25);' },
        legend: { top: 10, right: 16, textStyle: { color: t.muted } },
        animationDuration: 500,
      };
    }

    function role(c) {
      const r = colors();
      if (!c || c === 'accent') return r.accent;
      return r[c] || c;
    }

    // bars draws a chart of the lenses: horizontal bars, the first row on
    // top, each bar's value at its end
    function bars(v, t) {
      const labels = v.labels.slice().reverse();
      const series = (v.series || []).map((s, si) => ({
        type: 'bar', name: s.name || '', barMaxWidth: 18, itemStyle: { borderRadius: [0, 6, 6, 0] },
        label: { show: true, position: 'right', color: t.muted, fontSize: 11,
          formatter: (p) => (v.unit === '%' ? Math.round(p.value) + '%' : p.value.toLocaleString()) },
        emphasis: { focus: 'series' },
        data: s.values.slice().reverse().map((value, i) => {
          const at = labels.length - 1 - i;
          const c = (s.colors || [])[at] || s.color;
          const ids = (s.members || [])[at];
          axis(v.labels[at], ids);
          return item({ value, itemStyle: { color: gloss(role(c)) } }, ids,
            v.labels[at] + (s.name ? ' · ' + s.name : ''), si, i);
        }),
      }));
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: v.title, subtext: v.subtitle || '' }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'axis', axisPointer: { type: 'shadow' } }),
        legend: Object.assign(base(t).legend, { show: series.length > 1 }),
        grid: { left: 16, right: 56, top: v.subtitle ? 64 : 48, bottom: 28, containLabel: true },
        xAxis: { type: 'value', name: v.unit, nameLocation: 'end', max: v.max || null,
          nameTextStyle: { color: t.muted }, axisLabel: { color: t.muted },
          splitLine: { lineStyle: { color: t.grid, type: 'dashed' } } },
        yAxis: { type: 'category', data: labels, triggerEvent: true,
          axisLabel: { color: t.text, width: 220, overflow: 'truncate' },
          axisLine: { lineStyle: { color: t.grid } }, axisTick: { show: false } },
        series,
      });
    }

    // gloss is a bar's colour as a lit surface, lighter at its top
    function gloss(c) {
      return new window.echarts.graphic.LinearGradient(0, 0, 0, 1, [
        { offset: 0, color: mix(c, '#ffffff', 0.35) }, { offset: 0.55, color: c }, { offset: 1, color: mix(c, '#000000', 0.18) }]);
    }

    function mix(hex, to, f) {
      const p = (h) => [1, 3, 5].map((k) => parseInt(h.slice(k, k + 2), 16));
      if (!/^#[0-9a-f]{6}$/i.test(hex)) return hex;
      const a = p(hex);
      const b = p(to);
      return '#' + a.map((x, k) => Math.round(x + (b[k] - x) * f).toString(16).padStart(2, '0')).join('');
    }

    // flow draws where a subject's names are hosted: its addresses into
    // their networks, the networks into the autonomous systems announcing
    // them and those into the parties holding them, each link as wide as
    // the addresses it carries
    function flow(view, t) {
      const byID = new Map(view.nodes.map((n) => [n.id, n]));
      // the subject holds its networks as any party does
      const parties = new Set(view.edges.filter((e) => e.label === 'held_by').map((e) => e.to));
      const layerOf = (id) => (parties.has(id) ? 'provider' : (byID.get(id) || {}).layer);
      const tie = (layer, other) => (e) => [[e.from, e.to], [e.to, e.from]].find(([a, b]) => layerOf(a) === layer && layerOf(b) === other);
      const inNetwork = view.edges.map(tie('network', 'address')).filter(Boolean);
      const announced = new Map(view.edges.map(tie('network', 'autonomous_system')).filter(Boolean));
      const held = new Map(view.edges.map(tie('network', 'provider')).filter(Boolean));
      // each network carries its addresses, also those the view leaves out,
      // to the autonomous system announcing it and on to the party holding it
      const weight = new Map();
      const carry = (id, n) => weight.set(id, (weight.get(id) || 0) + n);
      const pairs = [];
      view.nodes.filter((n) => n.layer === 'network').forEach((n) => {
        const carried = n.addresses || inNetwork.filter(([net]) => net === n.id).length;
        if (!carried) return;
        carry(n.id, carried);
        const as = announced.get(n.id);
        const party = held.get(n.id);
        if (as) {
          carry(as, carried);
          pairs.push([n.id, as, carried]);
        }
        if (party) {
          carry(party, carried);
          pairs.push([as || n.id, party, carried]);
        }
      });
      // the largest nodes of each column keep their names; the rest of a
      // column is "other"
      const name = new Map();
      LAYERS.forEach((layer) => {
        const list = view.nodes.filter((n) => layerOf(n.id) === layer).sort((x, y) => (weight.get(y.id) || 0) - (weight.get(x.id) || 0));
        list.forEach((n, i) => name.set(n.id, i < FLOW_NODES ? n.label : 'other ' + LAYER_NAMES[layer]));
      });
      // the assets each named node stands for: "other" stands for several
      const named = new Map();
      name.forEach((k, id) => {
        if (!named.has(k)) named.set(k, []);
        named.get(k).push(id);
      });
      const links = new Map();
      const nodes = new Map();
      const add = (k, layer, id) => {
        if (!nodes.has(k)) nodes.set(k, { name: k, depth: LAYERS.indexOf(layer), id, layer });
      };
      pairs.forEach(([a, b, carried]) => {
        const la = layerOf(a);
        const ka = name.get(a);
        const kb = name.get(b);
        if (!ka || !kb || ka === kb) return;
        add(ka, la, a);
        add(kb, layerOf(b), b);
        const k = ka + '\u0000' + kb;
        links.set(k, (links.get(k) || 0) + carried);
      });
      const palette = Object.values(colors());
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: 'Where ' + view.root.label + '\'s names are hosted',
          subtext: 'networks → autonomous systems → hosting parties, each as wide as the addresses it carries' +
            (view.truncated && view.reason ? ' · partial: ' + view.reason : '') }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'item' }),
        series: [{
          type: 'sankey', top: 70, bottom: 16, left: 16, right: 140, nodeGap: 8, nodeWidth: 14, draggable: false,
          emphasis: { focus: 'adjacency' }, label: { color: t.text, fontSize: 11 },
          lineStyle: { color: 'gradient', opacity: 0.35, curveness: 0.5 },
          // a node is known by its name (an id would make the links name
          // ids); it carries the assets it stands for
          data: [...nodes.values()].map((n, i) => item({ name: n.name, depth: n.depth,
            itemStyle: { color: palette[i % palette.length], borderRadius: 4 } }, named.get(n.name), n.name, 0, i)),
          links: [...links.entries()].map(([k, value]) => {
            const [source, target] = k.split('\u0000');
            return { source, target, value };
          }),
        }],
      });
    }

    // timeline draws when the drawn assets were first stored, by month and
    // type, in the explorer's type colours
    function timeline(nodes, typeColors, t) {
      const months = new Map();
      const types = new Set();
      nodes.forEach((n) => {
        if (!n.created_at) return;
        const m = String(n.created_at).slice(0, 7);
        if (!/^\d{4}-\d{2}$/.test(m)) return;
        types.add(n.type);
        const row = months.get(m) || {};
        row[n.type] = row[n.type] || [];
        row[n.type].push(n.id);
        months.set(m, row);
      });
      const order = [...months.keys()].sort();
      order.forEach((m) => Object.values(months.get(m)).forEach((ids) => axis(m, ids)));
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: 'First stored',
          subtext: nodes.length.toLocaleString() + ' assets drawn, by month and type' }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'axis' }),
        legend: Object.assign(base(t).legend, { type: 'scroll', left: 12, right: 12, top: 52 }),
        grid: { left: 16, right: 24, top: 96, bottom: 28, containLabel: true },
        xAxis: { type: 'category', data: order, triggerEvent: true, axisLabel: { color: t.muted },
          axisLine: { lineStyle: { color: t.grid } } },
        yAxis: { type: 'value', name: 'assets', nameTextStyle: { color: t.muted }, axisLabel: { color: t.muted },
          splitLine: { lineStyle: { color: t.grid, type: 'dashed' } } },
        series: [...types].sort().map((type, si) => ({
          type: 'bar', stack: 'all', name: type, barMaxWidth: 28,
          itemStyle: { color: gloss(typeColors[type] || colors().accent) },
          emphasis: { focus: 'series' },
          data: order.map((m, i) => {
            const ids = months.get(m)[type] || [];
            return item({ value: ids.length }, ids, type + ' · ' + m, si, i);
          }),
        })),
      });
    }

    // treemap draws groups of counts: who owns what is drawn, each owner
    // split by asset type. A group with an asset behind it is a link to it.
    function treemap(v, t) {
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: v.title, subtext: v.subtitle || '' }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'item' }),
        series: [{
          type: 'treemap', top: 64, bottom: 8, left: 12, right: 12, roam: false, nodeClick: false,
          breadcrumb: { show: false }, leafDepth: 2,
          label: { color: '#ffffff', fontSize: 11, textShadowColor: 'rgba(0,0,0,.45)', textShadowBlur: 3 },
          upperLabel: { show: true, height: 22, color: t.text, fontWeight: 600 },
          itemStyle: { borderColor: t.pill, borderWidth: 2, gapWidth: 2, borderRadius: 6 },
          levels: [{ itemStyle: { borderColor: t.grid, borderWidth: 3, gapWidth: 4 } }, {}],
          // an owner stands for its record, an owner unknown for what it
          // holds, and an owner's type for its assets of the type; tiles
          // are not lit by mark()
          data: v.groups.map((g) => ({ name: g.name, value: g.children.reduce((n, c) => n + c.value, 0),
            ids: g.id ? [g.id] : g.children.flatMap((c) => c.ids || []), pick: g.name,
            itemStyle: { color: g.color, borderColor: g.color },
            children: g.children.map((c) => ({ name: c.name, value: c.value, ids: c.ids || [],
              pick: g.name + ' · ' + c.name, itemStyle: { color: gloss(c.color) } })) })),
        }],
      });
    }

    // esc writes collected text into a tooltip as text, never as markup
    function esc(v) {
      return String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;',
        "'": '&#39;' })[c]);
    }

    // grid draws a matrix of the hosts and the ports they offer services
    // on, each cell coloured by what the port means for its service
    function grid(v, t) {
      const m = v.matrix;
      const r = colors();
      const roles = { 1: r.accent, 2: r.warn };
      m.rows.forEach((row, i) => axis(row, (m.row_members || [])[i]));
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: v.title, subtext: v.subtitle || '' }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'item',
          formatter: (p) => esc(m.rows[p.value[1]]) + ' · port ' + esc(m.columns[p.value[0]]) + '<br>' +
            esc(m.legend[p.value[2]] || '') }),
        grid: { left: 16, right: 24, top: v.subtitle ? 84 : 70, bottom: 16, containLabel: true },
        xAxis: { type: 'category', data: m.columns, position: 'top', axisLabel: { color: t.muted, interval: 0 },
          axisLine: { lineStyle: { color: t.grid } }, splitArea: { show: false } },
        yAxis: { type: 'category', data: m.rows, inverse: true, triggerEvent: true,
          axisLabel: { color: t.text, width: 220, overflow: 'truncate' }, axisLine: { lineStyle: { color: t.grid } } },
        visualMap: { type: 'piecewise', orient: 'horizontal', right: 16, top: 10, textStyle: { color: t.muted },
          pieces: Object.entries(m.legend).map(([value, label]) => ({ value: Number(value), label,
            color: roles[value] || r.accent })) },
        series: [{ type: 'heatmap', data: m.cells.map((c, i) => item({ value: c }, (m.cell_members || [])[i],
          m.rows[c[1]] + ' · port ' + m.columns[c[0]], 0, i)), itemStyle: { borderColor: t.pill, borderWidth: 2, borderRadius: 4 },
          emphasis: { itemStyle: { shadowBlur: 8, shadowColor: 'rgba(0,0,0,.35)' } } }],
      });
    }

    // dates draws when items fall due, one row a group, coloured by how
    // near: past, within the warning, or later, with today marked
    function dates(v, t) {
      const r = colors();
      const now = Date.now();
      const warn = (v.warn_days || 30) * 86400000;
      const groups = [...new Set(v.dates.map((d) => d.group))].sort();
      const points = v.dates.map((d, i) => {
        const at = Date.parse(d.date + 'T00:00:00Z');
        const color = at < now ? r.bad : at - now < warn ? r.warn : r.good;
        return item({ value: [d.date, groups.indexOf(d.group), d.label], itemStyle: { color, opacity: 0.9,
          borderColor: t.pill, borderWidth: 1 } }, [d.id], d.label, 0, i);
      });
      const today = new Date().toISOString().slice(0, 10);
      return Object.assign(base(t), {
        title: Object.assign(base(t).title, { text: v.title, subtext: (v.subtitle ? v.subtitle + ' · ' : '') +
          'red: expired · amber: within ' + (v.warn_days || 30) + ' days · green: later' }),
        tooltip: Object.assign(base(t).tooltip, { trigger: 'item',
          formatter: (p) => esc(p.value[2]) + '<br>' + esc(groups[p.value[1]]) + ' · ' + esc(p.value[0]) }),
        grid: { left: 16, right: 32, top: 72, bottom: 56, containLabel: true },
        dataZoom: [{ type: 'slider', bottom: 12, height: 18, borderColor: t.grid, textStyle: { color: t.muted } },
          { type: 'inside' }],
        xAxis: { type: 'time', axisLabel: { color: t.muted }, axisLine: { lineStyle: { color: t.grid } },
          splitLine: { show: true, lineStyle: { color: t.grid, type: 'dashed' } } },
        yAxis: { type: 'category', data: groups, axisLabel: { color: t.text, width: 200, overflow: 'truncate' },
          axisLine: { lineStyle: { color: t.grid } } },
        series: [{ type: 'scatter', symbolSize: 11, data: points,
          markLine: { symbol: 'none', silent: true, label: { formatter: 'today', color: t.muted },
            lineStyle: { color: r.accent, type: 'dashed' }, data: [{ xAxis: today }] } }],
      });
    }

    // draw draws a chart built by build, which notes anew where each
    // asset is
    function draw(build) {
      where.clear();
      axisIds.clear();
      lit = [];
      box.dataset.lit = '0';
      const option = build();
      chart.clear();
      chart.setOption(option, true);
    }

    // a click on a mark, or on a row's or a column's label, picks the
    // assets it stands for; a link of the flow stands for none
    chart.on('click', (p) => {
      if (!opts.onPick) return;
      if (p.componentType === 'xAxis' || p.componentType === 'yAxis') {
        const ids = axisIds.get(p.value);
        if (ids) opts.onPick({ ids, label: String(p.value) });
        return;
      }
      if (p.dataType === 'edge' || !p.data || !p.data.ids) return;
      opts.onPick({ ids: p.data.ids, label: p.data.pick || p.name || '' });
    });

    // mark lights the marks that hold any of ids, and dims those it lit
    // before; it says how many it lit in the box's data-lit
    function mark(ids) {
      if (!chart) return;
      lit.forEach((m) => chart.dispatchAction(Object.assign({ type: 'downplay' }, m)));
      const seen = new Set();
      lit = [];
      (ids || []).forEach((id) => (where.get(id) || []).forEach((m) => {
        const k = m.seriesIndex + ':' + m.dataIndex;
        if (!seen.has(k) && lit.length < 200) {
          seen.add(k);
          lit.push(m);
        }
      }));
      lit.forEach((m) => chart.dispatchAction(Object.assign({ type: 'highlight' }, m)));
      box.dataset.lit = String(lit.length);
    }

    return {
      bars: (v, t) => draw(() => bars(v, t)),
      flow: (v, t) => draw(() => flow(v, t)),
      timeline: (nodes, typeColors, t) => draw(() => timeline(nodes, typeColors, t)),
      treemap: (v, t) => draw(() => treemap(v, t)),
      grid: (v, t) => draw(() => grid(v, t)),
      dates: (v, t) => draw(() => dates(v, t)),
      mark,
      // clear takes the chart away, so what is shown is never an earlier one
      clear: () => {
        where.clear();
        axisIds.clear();
        lit = [];
        box.dataset.lit = '0';
        chart.clear();
      },
      setTheme: (name) => { theme = name; },
      resize: () => chart.resize(),
      dispose: () => {
        chart.dispose();
        chart = null;
      },
    };
  }

  window.AmassCharts = { create };
})();
