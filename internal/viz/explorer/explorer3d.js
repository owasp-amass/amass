// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The look of the explorer's 3D view: glossy assets shaped by type under
// studio lighting, a glow on what is focused, selected or lit, a background
// with depth, labels near the focus and the selection, relations thick
// enough to take with a click, and a slow turn when asked. explorer.js
// hands it the drawing and what is focused and selected; this file draws
// them. It loads after the 3D library, which gives it three.js.
(function () {
  'use strict';

  const LOOKS = {
    // control room: deep navy, cyan accents, a soft glow
    dark: {
      bgTop: '#13294a', bgBottom: '#04070f', fog: 0x050a14, grid: 0x1c3554, gridOpacity: 0.35,
      bloom: { strength: 0.6, radius: 0.4, threshold: 0.93 }, link: '#5b7fa8', linkOpacity: 0.6,
      accent: '#38bdf8', signal: '#a855f7', attack: '#f43f5e', proposal: '#f59e0b', dim: '#2b3a52',
      exposure: 0.8, env: 0.35, roughness: 0.28, metalness: 0.1, clearcoat: 1, deepen: 0,
    },
    // graphite: neutral charcoal, a satin finish, amber accents
    graphite: {
      bgTop: '#34383f', bgBottom: '#101114', fog: 0x16171a, grid: 0x3a3e46, gridOpacity: 0.3,
      bloom: { strength: 0.45, radius: 0.4, threshold: 0.94 }, link: '#7a808a', linkOpacity: 0.6,
      accent: '#f5b84a', signal: '#c084fc', attack: '#f43f5e', proposal: '#fb923c', dim: '#33363c',
      exposure: 0.85, env: 0.45, roughness: 0.34, metalness: 0.4, clearcoat: 0.7, deepen: 0,
    },
    // studio light: soft grey to grey, deeper colours, almost no glow
    light: {
      bgTop: '#e5e8ed', bgBottom: '#c5ccd7', fog: 0xe3e7ec, grid: 0xaab4c4, gridOpacity: 0.45,
      bloom: { strength: 0.12, radius: 0.3, threshold: 0.99 }, link: '#475569', linkOpacity: 0.85,
      accent: '#2563eb', signal: '#7c3aed', attack: '#dc2626', proposal: '#d97706', dim: '#cbd2dc',
      exposure: 0.85, env: 0.5, roughness: 0.25, metalness: 0.05, clearcoat: 1, deepen: 0.12,
    },
  };

  // Above LITE assets the drawing is plain (no glow, simpler shapes and
  // materials, labels only on the focus and the selection), so a large
  // window stays smooth.
  const LITE = 1200;
  // LABELS is how many of the selection's neighbours are labelled.
  const LABELS = 12;
  // the widths of relations, in the drawing's units: wide enough to take
  const WIDTH = { base: 0.9, lit: 1.8, hover: 2.6 };

  function create(box, opts) {
    const X = window.AmassThree;
    const T = X.THREE;
    const css2d = new X.CSS2DRenderer();
    css2d.domElement.classList.add('labels3d');
    const fg = window.ForceGraph3D({ extraRenderers: [css2d], controlType: 'trackball',
      rendererConfig: { antialias: true, powerPreference: 'high-performance' } })(box);
    let theme = opts.theme in LOOKS ? opts.theme : 'dark';
    let look = LOOKS[theme];
    let lite = false;
    let hoverLink = null;
    let turning = false;
    let resumeTimer = 0;
    const geometries = new Map();
    const materials = new Map();

    const renderer = fg.renderer();
    renderer.toneMapping = T.ACESFilmicToneMapping;
    renderer.outputColorSpace = T.SRGBColorSpace;
    const scene = fg.scene();
    const pmrem = new T.PMREMGenerator(renderer);
    scene.environment = pmrem.fromScene(new X.RoomEnvironment(), 0.04).texture;
    const key = new T.DirectionalLight(0xffffff, 0.9);
    key.position.set(120, 200, 160);
    scene.add(key);
    const grid = new T.GridHelper(4000, 120, look.grid, look.grid);
    grid.material.transparent = true;
    grid.material.depthWrite = false;
    scene.add(grid);
    const bloom = new X.UnrealBloomPass(new T.Vector2(box.clientWidth || 1, box.clientHeight || 1), 0.5, 0.4, 0.9);
    fg.postProcessingComposer().addPass(bloom);
    const controls = fg.controls();
    // the drawing turns any way and as far as it is dragged, over the top
    // and round again; the page has its own keys
    controls.rotateSpeed = 2.5;
    controls.dynamicDampingFactor = 0.12;
    controls.keys = ['', '', ''];
    new ResizeObserver(() => controls.handleResize()).observe(box);
    // said on the drawing: whether its top is up
    const upright = () => { box.dataset.upright = String(fg.camera().up.y >= 0); };
    controls.addEventListener('change', upright);
    // a person moving the view stops the turn, which resumes when they stop
    controls.addEventListener('start', () => {
      clearTimeout(resumeTimer);
      slowTurn(false);
    });
    controls.addEventListener('end', () => {
      clearTimeout(resumeTimer);
      if (turning) resumeTimer = setTimeout(() => slowTurn(turning), 4000);
    });

    // slowTurn turns the drawing about the screen's upright, once in two
    // minutes, until it is stopped
    let turnFrame = 0;
    function slowTurn(on) {
      cancelAnimationFrame(turnFrame);
      turnFrame = 0;
      if (!on) return;
      let last = 0;
      const step = (now) => {
        turnFrame = requestAnimationFrame(step);
        const camera = fg.camera();
        // a page left in the background goes on where it was
        const angle = last ? -Math.min(now - last, 100) * Math.PI / 60000 : 0;
        last = now;
        camera.position.sub(controls.target).applyAxisAngle(camera.up, angle).add(controls.target);
      };
      turnFrame = requestAnimationFrame(step);
    }

    // level puts the drawing's top up again
    function level() {
      fg.camera().up.set(0, 1, 0);
      upright();
    }

    function gradient(top, bottom) {
      const c = document.createElement('canvas');
      c.width = 4;
      c.height = 256;
      const x = c.getContext('2d');
      const g = x.createLinearGradient(0, 0, 0, 256);
      g.addColorStop(0, top);
      g.addColorStop(1, bottom);
      x.fillStyle = g;
      x.fillRect(0, 0, 4, 256);
      const t = new T.CanvasTexture(c);
      t.colorSpace = T.SRGBColorSpace;
      return t;
    }

    // the ring drawn around the focus and the selection always faces the
    // camera
    const ringTexture = (() => {
      const c = document.createElement('canvas');
      c.width = c.height = 128;
      const x = c.getContext('2d');
      x.strokeStyle = '#ffffff';
      x.lineWidth = 7;
      x.beginPath();
      x.arc(64, 64, 54, 0, Math.PI * 2);
      x.stroke();
      return new T.CanvasTexture(c);
    })();

    // the dashed ring of an asset marked by an overlay (new, or named by a
    // reconcile file), in the overlay's colour (n.halo); it faces the
    // camera, as the focus's ring does
    const haloTexture = (() => {
      const c = document.createElement('canvas');
      c.width = c.height = 128;
      const x = c.getContext('2d');
      x.strokeStyle = '#ffffff';
      x.lineWidth = 6;
      x.setLineDash([14, 9]);
      x.beginPath();
      x.arc(64, 64, 56, 0, Math.PI * 2);
      x.stroke();
      return new T.CanvasTexture(c);
    })();

    function geometry(type) {
      const k = (lite ? 'lite:' : '') + type;
      if (geometries.has(k)) return geometries.get(k);
      const seg = lite ? 10 : 32;
      let g;
      switch (type) {
        case 'Organization': g = new T.CylinderGeometry(5.5, 5.5, 3, 6); g.rotateX(Math.PI / 2); break;
        case 'IPAddress': g = new T.OctahedronGeometry(3.2, 0); break;
        case 'Netblock': case 'IPNetRecord': case 'DomainRecord': case 'File':
          g = lite ? new T.BoxGeometry(6, 3.8, 3.8) : new X.RoundedBoxGeometry(6, 3.8, 3.8, 3, 1); break;
        case 'AutonomousSystem': case 'AutnumRecord': g = new T.DodecahedronGeometry(4.2, 0); break;
        case 'Service': g = new T.ConeGeometry(3, 4.6, lite ? 8 : 24); break;
        case 'TLSCertificate': case 'Identifier': g = new T.CapsuleGeometry(1.6, 3, 4, lite ? 8 : 16); break;
        case 'Person': case 'ContactRecord': case 'Phone': case 'StreetAddress':
          g = new T.CapsuleGeometry(2.3, 2.4, 4, lite ? 8 : 20); break;
        case 'Product': case 'ProductRelease': g = new T.IcosahedronGeometry(3.8, 0); break;
        case 'URL': g = new T.SphereGeometry(2, seg, Math.round(seg * 0.7)); break;
        default: g = new T.SphereGeometry(3.4, seg, Math.round(seg * 0.7));
      }
      geometries.set(k, g);
      return g;
    }

    // material is shared by the assets of one colour and one mark
    function material(color, mark) {
      const k = theme + (lite ? ':lite:' : ':') + color + ':' + mark;
      if (materials.has(k)) return materials.get(k);
      const c = new T.Color(mark === 'dim' ? look.dim : color || '#9ca3af');
      if (look.deepen && mark !== 'dim') c.offsetHSL(0, 0.05, -look.deepen);
      let m;
      if (mark === 'group') {
        m = new T.MeshPhysicalMaterial({ color: c, roughness: 0.1, metalness: 0, transmission: lite ? 0 : 0.6,
          transparent: true, opacity: 0.45, thickness: 2 });
      } else if (lite) {
        m = new T.MeshLambertMaterial({ color: c, transparent: mark === 'dim', opacity: mark === 'dim' ? 0.35 : 1,
          emissive: c, emissiveIntensity: mark === 'focus' || mark === 'selected' ? 0.35 : 0 });
      } else {
        m = new T.MeshPhysicalMaterial({ color: c, roughness: look.roughness, metalness: look.metalness,
          clearcoat: look.clearcoat, clearcoatRoughness: 0.06, transparent: mark === 'dim',
          opacity: mark === 'dim' ? 0.35 : 1, emissive: c,
          emissiveIntensity: mark === 'focus' ? 0.9 : mark === 'selected' ? 0.6 : 0 });
      }
      materials.set(k, m);
      return m;
    }

    // nodeObject is an asset's shape; marks() decorates it
    function nodeObject(n) {
      const g = new T.Group();
      const mesh = new T.Mesh(geometry(n.group ? 'group' : n.type), material(n.color, n.group ? 'group' : ''));
      g.add(mesh);
      g.userData = { mesh, n };
      return g;
    }

    // label is a name over an asset: an anchor of no size at the asset,
    // which the label renderer places, holding the name just above it
    function label(text, strong) {
      const div = document.createElement('div');
      div.className = 'label3d' + (strong ? ' strong' : '');
      const span = document.createElement('span');
      span.textContent = text;
      div.append(span);
      return new X.CSS2DObject(div);
    }

    function decorate(n, s) {
      const g = n.__threeObj;
      if (!g || !g.userData.mesh) return;
      const focus = n.id === s.focus;
      const selected = n.id === s.selected;
      const mark = n.dim ? 'dim' : n.group ? 'group' : focus ? 'focus' : selected ? 'selected' : '';
      const ud = g.userData;
      ud.mesh.material = material(n.color, mark);
      const size = Math.max(1, Math.min(2.4, 1.1 + ((n.size || 16) - 16) / 28));
      ud.mesh.scale.setScalar(focus ? 2 : size);
      const ring = focus || selected;
      if (ring && !ud.ring) {
        ud.ring = new T.Sprite(new T.SpriteMaterial({ map: ringTexture, color: new T.Color(look.accent),
          transparent: true, depthWrite: false }));
        g.add(ud.ring);
      }
      if (ud.ring) {
        ud.ring.visible = ring;
        ud.ring.material.color.set(look.accent);
        ud.ring.scale.setScalar(focus ? 22 : 14);
      }
      if (n.halo && !ud.halo) {
        ud.halo = new T.Sprite(new T.SpriteMaterial({ map: haloTexture, transparent: true, depthWrite: false }));
        g.add(ud.halo);
      }
      if (ud.halo) {
        ud.halo.visible = !!n.halo && !n.dim;
        if (n.halo) ud.halo.material.color.set(n.halo);
        // outside the focus's and the selection's ring
        ud.halo.scale.setScalar(focus ? 27 : 18);
      }
      const named = focus || selected || (!lite && s.labelled.has(n.id));
      if (named && !ud.label) {
        ud.label = label(n.label, focus || selected);
        g.add(ud.label);
      }
      if (ud.label) {
        ud.label.visible = named;
        ud.label.element.classList.toggle('strong', focus || selected);
        ud.label.element.firstChild.textContent = n.label;
        ud.label.element.dataset.id = n.id;
      }
    }

    function linkColor(l) {
      if (l.id === hoverLink || l.id === state().selectedEdge) return look.accent;
      if (l.attack) return look.attack;
      if (l.proposal) return look.proposal;
      if (l.signal) return look.signal;
      if (l.lit) return look.accent;
      if (l.dim) return faint(look.link);
      return look.link;
    }

    // faint is a colour as the relations beside what is lit are drawn: seen,
    // and out of the way
    const faint = (hex) => `rgba(${parseInt(hex.slice(1, 3), 16)},${parseInt(hex.slice(3, 5), 16)},${parseInt(hex.slice(5, 7), 16)},0.22)`;

    function linkWidth(l) {
      if (l.lit || l.attack || l.id === state().selectedEdge) return WIDTH.lit;
      return WIDTH.base;
    }

    const state = () => opts.state();

    // the library's lines are 30 long: a little longer, they are easier to follow
    fg.d3Force('link').distance(45);

    fg.nodeThreeObject(nodeObject)
      .nodeLabel((n) => opts.tooltip(n))
      .linkLabel((l) => opts.linkTooltip(l))
      .linkCurvature((l) => l.bend || 0)
      .linkCurveRotation((l) => l.turn || 0)
      .linkColor(linkColor)
      .linkWidth(linkWidth)
      .linkResolution(8)
      .linkDirectionalArrowLength(3.5)
      .linkDirectionalArrowRelPos(1)
      .linkDirectionalArrowColor(linkColor)
      .linkDirectionalParticles((l) => (l.attack || l.lit ? 3 : l.signal ? 2 : 0))
      .linkDirectionalParticleWidth(1.8)
      .linkDirectionalParticleColor(linkColor)
      .linkDirectionalParticleSpeed(0.006)
      .showNavInfo(false)
      .onNodeClick((n) => opts.onNode(n))
      .onNodeRightClick((n) => opts.onNodeMore(n))
      .onLinkClick((l) => opts.onLink(l))
      .onBackgroundClick((ev) => {
        const near = nearestLink(ev);
        if (near) opts.onLink(near);
        else opts.onBackground();
      })
      .onEngineStop(() => placeFloor());

    // the floor sits under the drawing and the fog thins with its size
    function placeFloor() {
      const ns = fg.graphData().nodes.filter((n) => isFinite(n.x));
      if (!ns.length) return;
      let minY = Infinity;
      const c = { x: 0, y: 0, z: 0 };
      ns.forEach((n) => {
        c.x += n.x; c.y += n.y; c.z += n.z;
        minY = Math.min(minY, n.y);
      });
      c.x /= ns.length; c.y /= ns.length; c.z /= ns.length;
      const ds = ns.map((n) => Math.hypot(n.x - c.x, n.y - c.y, n.z - c.z)).sort((a, b) => a - b);
      const r = Math.max(40, ds[Math.floor(ds.length * 0.9)] || 40);
      grid.position.set(c.x, minY - r * 0.25, c.z);
      scene.fog.density = (theme === 'light' ? 0.03 : 0.35) / r;
    }

    // nearestLink is the drawn relation nearest a click or the pointer on
    // the screen, within reach pixels, as the 2D view picks one: a thin
    // line far away is still easy to take
    function nearestLink(ev, reach) {
      const rect = box.getBoundingClientRect();
      const px = ev.clientX - rect.left;
      const py = ev.clientY - rect.top;
      const r = reach || opts.reach;
      let best = null;
      let bestD = r;
      for (const l of fg.graphData().links) {
        if (l.dim || typeof l.source !== 'object' || typeof l.target !== 'object') continue;
        // a bowed relation is taken along its bow
        const along = l.__curve ? l.__curve.getPoints(6) : [l.source, l.target];
        const at = along.map((p) => fg.graph2ScreenCoords(p.x, p.y, p.z));
        for (let i = 1; i < at.length; i++) {
          const s = at[i - 1];
          const t = at[i];
          if (!isFinite(s.x) || !isFinite(t.x)) continue;
          if (Math.min(s.x, t.x) - r > px || Math.max(s.x, t.x) + r < px ||
              Math.min(s.y, t.y) - r > py || Math.max(s.y, t.y) + r < py) continue;
          const d = opts.segDist(px, py, s.x, s.y, t.x, t.y);
          if (d < bestD) {
            bestD = d;
            best = l;
          }
        }
      }
      return best;
    }

    // hover lights the relation a click would take, without rebuilding the
    // drawing: its tube is widened and recoloured in place
    function setHover(l) {
      const id = l ? l.id : null;
      if (id === hoverLink) return;
      const old = hoverLink && fg.graphData().links.find((x) => x.id === hoverLink);
      hoverLink = id;
      [old, l].forEach((x) => {
        const line = x && x.__lineObj;
        if (!line) return;
        const on = x.id === hoverLink;
        // a bow's tube holds its place in its shape: it is only recoloured
        const k = on && !x.__curve ? WIDTH.hover / linkWidth(x) : 1;
        line.scale.x = k;
        line.scale.y = k;
        // the library shares a material among relations of one colour, so
        // the lit one gets a material of its own and gives it back after
        if (on && !line.userData.own) {
          line.userData.own = line.material;
          hoverMaterial.color.set(look.accent);
          line.material = hoverMaterial;
        } else if (!on && line.userData.own) {
          line.material = line.userData.own;
          line.userData.own = null;
        }
      });
      box.style.cursor = l ? 'pointer' : '';
    }

    const hoverMaterial = new T.MeshBasicMaterial({ color: new T.Color(look.accent) });
    let overNode = null;
    let hoverAt = null;
    let frame = 0;
    fg.onNodeHover((n) => {
      overNode = n;
      if (n) setHover(null);
      box.style.cursor = n ? 'pointer' : hoverLink ? 'pointer' : '';
    });
    box.addEventListener('pointermove', (ev) => {
      hoverAt = ev;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        if (hoverAt && !overNode) setHover(nearestLink(hoverAt));
      });
    });
    box.addEventListener('pointerleave', () => { hoverAt = null; setHover(null); });

    function setTheme(t) {
      theme = t in LOOKS ? t : 'dark';
      look = LOOKS[theme];
      scene.background = gradient(look.bgTop, look.bgBottom);
      scene.fog = new T.FogExp2(look.fog, 0.002);
      scene.environmentIntensity = look.env;
      renderer.toneMappingExposure = look.exposure;
      fg.linkOpacity(look.linkOpacity);
      grid.material.color.set(look.grid);
      grid.material.opacity = look.gridOpacity;
      bloom.strength = look.bloom.strength;
      bloom.radius = look.bloom.radius;
      bloom.threshold = look.bloom.threshold;
      box.dataset.look = theme;
      placeFloor();
    }

    // setData draws a window; marks() then decorates it
    function setData(nodes, links) {
      const wasLite = lite;
      lite = nodes.length > LITE;
      bloom.enabled = !lite;
      grid.visible = true;
      if (wasLite !== lite) fg.nodeThreeObject((n) => nodeObject(n));
      hoverLink = null;
      // how many relations are drawn, and how many bow beside another of
      // their pair, is said on the drawing, as data-look says its look
      box.dataset.bowed = links.filter((l) => l.bend).length;
      box.dataset.relations = links.length;
      fg.graphData({ nodes, links });
      marks();
    }

    // marks shows what is focused and selected, and labels the selection's
    // neighbours
    function marks() {
      const s = state();
      const labelled = new Set();
      // the neighbours are named unless that is turned off (labels false)
      if (s.selected && s.labels !== false) {
        for (const l of fg.graphData().links) {
          if (labelled.size >= LABELS) break;
          const a = typeof l.source === 'object' ? l.source.id : l.source;
          const b = typeof l.target === 'object' ? l.target.id : l.target;
          if (a === s.selected) labelled.add(b);
          if (b === s.selected) labelled.add(a);
        }
      }
      const sv = { focus: s.focus, selected: s.selected, labelled };
      fg.linkColor(linkColor).linkWidth(linkWidth);
      // the node objects exist once the library has drawn them
      let tries = 0;
      // what is ringed is said on the drawing, by colour, as data-look says
      // its look
      const halos = fg.graphData().nodes.filter((n) => n.halo && !n.dim).map((n) => n.halo);
      box.dataset.ringed = [...new Set(halos)].sort().map((c) => c + ':' +
        halos.filter((h) => h === c).length).join(' ');
      const apply = () => {
        const ns = fg.graphData().nodes;
        ns.forEach((n) => decorate(n, sv));
        if (ns.some((n) => !n.__threeObj) && ++tries < 20) requestAnimationFrame(apply);
      };
      requestAnimationFrame(apply);
    }

    function turn(on) {
      turning = on;
      clearTimeout(resumeTimer);
      slowTurn(on);
    }

    setTheme(theme);
    return { fg, setTheme, setData, marks, turn, level, nearestLink, isLite: () => lite };
  }

  window.Amass3D = { create, LOOKS, LITE };
})();
