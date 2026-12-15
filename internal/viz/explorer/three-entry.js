// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The 3D library the explorer loads: 3d-force-graph, and the parts of
// three.js the explorer's 3D look uses (studio lighting, the glow, rounded
// shapes and labels), all on one copy of three.js. the update program builds it into
// 3d-force-graph.min.js; the page itself never loads this file.
import ForceGraph3D from '3d-force-graph';
import * as THREE from 'three';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js';
import { CSS2DRenderer, CSS2DObject } from 'three/examples/jsm/renderers/CSS2DRenderer.js';

window.ForceGraph3D = ForceGraph3D;
window.AmassThree = { THREE, UnrealBloomPass, RoomEnvironment, RoundedBoxGeometry, CSS2DRenderer, CSS2DObject };
