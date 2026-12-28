/* CleanRoom X-Ray — 60fps 3D Isometric Voxel / Pixel-Art PC Anatomy Engine */
(function () {
	"use strict";

	const PALETTES = {
		idle: {
			top: "#7dd3fc",
			left: "#0284c7",
			right: "#075985",
			glow: "#38bdf8",
			edge: "#e0f2fe",
		},
		clean: {
			top: "#6ee7b7",
			left: "#10b981",
			right: "#047857",
			glow: "#34d399",
			edge: "#d1fae5",
		},
		review: {
			top: "#fde68a",
			left: "#f59e0b",
			right: "#b45309",
			glow: "#fbbf24",
			edge: "#fef3c7",
		},
		alert: {
			top: "#fda4af",
			left: "#f43f5e",
			right: "#9f1239",
			glow: "#fb7185",
			edge: "#ffe4e6",
		},
		metal: {
			top: "#475569",
			left: "#334155",
			right: "#1e293b",
			glow: "#64748b",
			edge: "#94a3b8",
		},
		chassis: {
			top: "#293b55",
			left: "#192638",
			right: "#0f1724",
			glow: "#22d3ee",
			edge: "#475569",
		},
		pcb: {
			top: "#154c49",
			left: "#0d3533",
			right: "#082221",
			glow: "#2dd4bf",
			edge: "#2dd4bf",
		},
		glass: {
			top: "rgba(34,211,238,0.16)",
			left: "rgba(14,165,233,0.10)",
			right: "rgba(7,89,133,0.12)",
			glow: "#22d3ee",
			edge: "rgba(103,232,249,0.55)",
		},
		base: {
			top: "#1a283d",
			left: "#101a2a",
			right: "#090f19",
			glow: "#22d3ee",
			edge: "#2b4264",
		},
	};

	const MODULE_SPECS = [
		{
			key: "defender_audit",
			labelAnchor: [-46, -54, 48],
			labelDir: -1,
			basePos: [-12, -30, 14],
			size: [18, 12, 20],
			explodeVec: [-28, -20, 26],
			icon: "DEF",
		},
		{
			key: "persistence",
			labelAnchor: [-60, -14, -48],
			labelDir: -1,
			basePos: [-16, -2, -16],
			size: [20, 14, 16],
			explodeVec: [-30, 6, -22],
			icon: "PER",
		},
		{
			key: "suspicious_drops",
			labelAnchor: [58, -18, -48],
			labelDir: 1,
			basePos: [14, -6, -18],
			size: [16, 12, 18],
			explodeVec: [26, 2, -26],
			icon: "DRP",
		},
		{
			key: "network_snapshot",
			labelAnchor: [54, -50, 34],
			labelDir: 1,
			basePos: [18, -32, 14],
			size: [12, 18, 16],
			explodeVec: [32, -16, 20],
			icon: "NET",
		},
		{
			key: "browser_extensions",
			labelAnchor: [54, 28, 48],
			labelDir: 1,
			basePos: [16, 14, 24],
			size: [16, 12, 14],
			explodeVec: [26, 14, 28],
			icon: "EXT",
		},
		{
			key: "power_timeline",
			labelAnchor: [-56, 36, 48],
			labelDir: -1,
			basePos: [-16, 18, 20],
			size: [18, 10, 12],
			explodeVec: [-28, 16, 22],
			icon: "PWR",
		},
	];

	const CAMERA_PRESETS = {
		iso: { yaw: -0.68, pitch: 0.48, zoom: 1.0, autoOrbit: false, xray: false },
		xray: { yaw: -0.45, pitch: 0.34, zoom: 1.08, autoOrbit: false, xray: true },
		top: { yaw: -0.78, pitch: 1.05, zoom: 0.94, autoOrbit: false, xray: true },
		orbit: { yaw: -0.68, pitch: 0.48, zoom: 1.0, autoOrbit: true, xray: true },
	};

	function createEngine(opts) {
		const pixCanvas = opts.pixCanvas;
		const hudCanvas = opts.hudCanvas;
		const pctx = pixCanvas.getContext("2d", { alpha: true });
		const hctx = hudCanvas.getContext("2d");

		const PIX_SCALE = 2;
		let cw = 640,
			ch = 480,
			pw = 320,
			ph = 240;
		let rafId = 0;
		let tick = 0;
		let reducedMotion =
			window.matchMedia &&
			window.matchMedia("(prefers-reduced-motion: reduce)").matches;

		let camMode = "iso";
		let targetYaw = CAMERA_PRESETS.iso.yaw;
		let targetPitch = CAMERA_PRESETS.iso.pitch;
		let targetZoom = CAMERA_PRESETS.iso.zoom;
		let yaw = targetYaw;
		let pitch = targetPitch;
		let zoom = targetZoom;
		let explode = 0.28;
		let targetExplode = 0.28;

		let selectedKey = "defender_audit";
		let hoveredKey = null;
		let states = {
			defender_audit: "idle",
			persistence: "idle",
			suspicious_drops: "idle",
			network_snapshot: "idle",
			browser_extensions: "idle",
			power_timeline: "idle",
		};
		let counts = {
			defender_audit: "—",
			persistence: "—",
			suspicious_drops: "—",
			network_snapshot: "—",
			browser_extensions: "—",
			power_timeline: "—",
		};
		let labels = {
			defender_audit: "Defender",
			persistence: "Persistence",
			suspicious_drops: "Drops",
			network_snapshot: "Network",
			browser_extensions: "Extensions",
			power_timeline: "Power",
		};

		let dragging = false;
		let dragStartX = 0;
		let dragStartY = 0;
		let dragMoved = false;
		let hitBoxes = [];

		const onSelect =
			typeof opts.onSelect === "function" ? opts.onSelect : function () {};

		function resize() {
			const rect = pixCanvas.parentElement.getBoundingClientRect();
			cw = Math.max(260, Math.floor(rect.width));
			ch = Math.max(240, Math.floor(rect.height));
			pw = Math.max(130, Math.floor(cw / PIX_SCALE));
			ph = Math.max(120, Math.floor(ch / PIX_SCALE));
			pixCanvas.width = pw;
			pixCanvas.height = ph;
			pctx.imageSmoothingEnabled = false;

			const dpr = Math.min(window.devicePixelRatio || 1, 2);
			hudCanvas.width = Math.floor(cw * dpr);
			hudCanvas.height = Math.floor(ch * dpr);
			hctx.setTransform(dpr, 0, 0, dpr, 0, 0);
		}

		function project(x, y, z, bobY) {
			const cy = Math.cos(yaw),
				sy = Math.sin(yaw);
			const cp = Math.cos(pitch),
				sp = Math.sin(pitch);

			const rx = x * cy - z * sy;
			const rz = x * sy + z * cy;
			const ry = y + (bobY || 0);

			const sy2 = ry * cp - rz * sp;
			const sz2 = ry * sp + rz * cp;

			const baseScale = Math.min(pw, ph) / 145;
			const s = baseScale * zoom;
			return {
				x: pw * 0.5 + rx * s,
				y: ph * 0.53 + sy2 * s,
				d: sz2,
			};
		}

		function poly(ctx, pts, fill, stroke, lineW) {
			ctx.beginPath();
			ctx.moveTo(Math.round(pts[0].x), Math.round(pts[0].y));
			for (let i = 1; i < pts.length; i++) {
				ctx.lineTo(Math.round(pts[i].x), Math.round(pts[i].y));
			}
			ctx.closePath();
			if (fill) {
				ctx.fillStyle = fill;
				ctx.fill();
			}
			if (stroke) {
				ctx.strokeStyle = stroke;
				ctx.lineWidth = lineW || 1;
				ctx.stroke();
			}
		}

		function pushBox(queue, cx, cy, cz, sx, sy, sz, pal, bobY, optsBox) {
			const hx = sx * 0.5,
				hy = sy * 0.5,
				hz = sz * 0.5;
			const v = [
				project(cx - hx, cy - hy, cz - hz, bobY),
				project(cx + hx, cy - hy, cz - hz, bobY),
				project(cx + hx, cy + hy, cz - hz, bobY),
				project(cx - hx, cy + hy, cz - hz, bobY),
				project(cx - hx, cy - hy, cz + hz, bobY),
				project(cx + hx, cy - hy, cz + hz, bobY),
				project(cx + hx, cy + hy, cz + hz, bobY),
				project(cx - hx, cy + hy, cz + hz, bobY),
			];

			const faces = [
				{ idx: [0, 1, 5, 4], col: pal.top, bias: -0.02 },
				{ idx: [2, 3, 7, 6], col: pal.right, bias: 0.02 },
				{ idx: [0, 3, 7, 4], col: pal.left, bias: 0.0 },
				{ idx: [1, 2, 6, 5], col: pal.right, bias: 0.0 },
				{ idx: [4, 5, 6, 7], col: pal.left, bias: 0.01 },
				{ idx: [0, 1, 2, 3], col: pal.right, bias: 0.01 },
			];

			const borderCol =
				optsBox && optsBox.highlight
					? "#ffffff"
					: optsBox && optsBox.edge
						? optsBox.edge
						: "#050911";
			const lineW = optsBox && optsBox.highlight ? 1.5 : 1;

			for (let i = 0; i < faces.length; i++) {
				const f = faces[i];
				const pts = [v[f.idx[0]], v[f.idx[1]], v[f.idx[2]], v[f.idx[3]]];
				// Backface cull in 2D screen space (signed area) — keep transparent glass double-sided
				const depth =
					(pts[0].d + pts[1].d + pts[2].d + pts[3].d) * 0.25 + f.bias;
				queue.push({
					depth: depth,
					pts: pts,
					fill: f.col,
					stroke: optsBox && optsBox.noStroke ? null : borderCol,
					lineW: lineW,
					moduleKey: optsBox && optsBox.moduleKey ? optsBox.moduleKey : null,
					isGlass: !!(optsBox && optsBox.isGlass),
				});
			}

			if (optsBox && optsBox.moduleKey) {
				let minX = Infinity,
					maxX = -Infinity,
					minY = Infinity,
					maxY = -Infinity;
				for (let i = 0; i < v.length; i++) {
					if (v[i].x < minX) minX = v[i].x;
					if (v[i].x > maxX) maxX = v[i].x;
					if (v[i].y < minY) minY = v[i].y;
					if (v[i].y > maxY) maxY = v[i].y;
				}
				return {
					minX,
					maxX,
					minY,
					maxY,
					cx: (minX + maxX) * 0.5,
					cy: (minY + maxY) * 0.5,
				};
			}
			return null;
		}

		function drawBackground() {
			pctx.fillStyle = "#060c16";
			pctx.fillRect(0, 0, pw, ph);

			// Subtle starfield pixels
			for (let i = 0; i < 24; i++) {
				const sx = (i * 47 + 19) % pw;
				const sy = (i * 23 + 7) % Math.floor(ph * 0.72);
				const a = 0.14 + 0.14 * Math.sin(tick * 1.4 + i);
				pctx.fillStyle = "rgba(125,211,252," + a.toFixed(2) + ")";
				pctx.fillRect(sx, sy, 1, 1);
			}

			// Isometric blueprint floor grid beneath the PC platform
			pctx.strokeStyle = "rgba(34,211,238,0.11)";
			pctx.lineWidth = 1;
			for (let g = -60; g <= 60; g += 20) {
				const a = project(g, 38, -60, 0);
				const b = project(g, 38, 60, 0);
				pctx.beginPath();
				pctx.moveTo(Math.round(a.x), Math.round(a.y));
				pctx.lineTo(Math.round(b.x), Math.round(b.y));
				pctx.stroke();

				const c = project(-60, 38, g, 0);
				const d = project(60, 38, g, 0);
				pctx.beginPath();
				pctx.moveTo(Math.round(c.x), Math.round(c.y));
				pctx.lineTo(Math.round(d.x), Math.round(d.y));
				pctx.stroke();
			}
		}

		function drawFrame() {
			const preset = CAMERA_PRESETS[camMode] || CAMERA_PRESETS.iso;
			if (preset.autoOrbit && !dragging && !reducedMotion) {
				targetYaw += 0.0045;
			}

			yaw += (targetYaw - yaw) * 0.1;
			pitch += (targetPitch - pitch) * 0.1;
			zoom += (targetZoom - zoom) * 0.1;
			explode += (targetExplode - explode) * 0.12;

			const bobY = reducedMotion ? 0 : Math.sin(tick * 1.8) * 1.8;
			const xrayMode = preset.xray || explode > 0.35;

			drawBackground();

			const queue = [];

			// Floating chassis base plinth
			pushBox(queue, 0, 34, 0, 74, 5, 62, PALETTES.base, bobY * 0.25, {
				edge: "#22d3ee",
			});
			pushBox(queue, 0, 31, 0, 62, 2, 50, PALETTES.metal, bobY * 0.25, {
				edge: "#334155",
			});

			// Core PC tower frame pillars (skeleton visible in X-Ray mode)
			const pillarPos = [
				[-27, 0, -24],
				[27, 0, -24],
				[-27, 0, 24],
				[27, 0, 24],
			];
			for (let i = 0; i < pillarPos.length; i++) {
				const p = pillarPos[i];
				pushBox(queue, p[0], p[1], p[2], 3, 58, 3, PALETTES.metal, bobY);
			}

			// Tower bottom & top plates
			pushBox(queue, 0, 27, 0, 56, 3, 50, PALETTES.chassis, bobY);
			pushBox(
				queue,
				0,
				-28 - explode * 10,
				0,
				56,
				3,
				50,
				PALETTES.chassis,
				bobY,
				{ edge: "#38bdf8" },
			);

			// Motherboard PCB backbone slab
			pushBox(queue, 0, 2, -21, 48, 48, 3, PALETTES.pcb, bobY, {
				edge: "#14b8a6",
			});

			// CPU cooler fan block center
			pushBox(queue, 0, -2, -16, 16, 16, 7, PALETTES.metal, bobY, {
				edge: "#64748b",
			});

			// RAM sticks
			pushBox(queue, 12, -10, -14, 3, 18, 5, PALETTES.idle, bobY);
			pushBox(queue, 17, -10, -14, 3, 18, 5, PALETTES.idle, bobY);

			// Rear backplate & PSU bay
			pushBox(queue, -25, 16, 0, 4, 16, 44, PALETTES.chassis, bobY);

			// Glass side panel slides outward when X-Ray or explode increases
			const glassOffsetZ = 25 + explode * 18;
			if (!xrayMode) {
				pushBox(queue, 0, 0, glassOffsetZ, 54, 52, 2, PALETTES.glass, bobY, {
					isGlass: true,
					edge: "rgba(34,211,238,0.48)",
				});
			} else {
				pushBox(
					queue,
					0,
					0,
					glassOffsetZ + 8,
					54,
					52,
					1.5,
					PALETTES.glass,
					bobY,
					{ isGlass: true, edge: "rgba(34,211,238,0.28)" },
				);
			}

			// 6 Interactive Forensic Voxel Modules
			const moduleAnchors = {};
			for (let i = 0; i < MODULE_SPECS.length; i++) {
				const m = MODULE_SPECS[i];
				const st = states[m.key] || "idle";
				const pal = PALETTES[st] || PALETTES.idle;
				const isFocus = hoveredKey === m.key || selectedKey === m.key;
				const mx = m.basePos[0] + m.explodeVec[0] * explode;
				const my =
					m.basePos[1] +
					m.explodeVec[1] * explode +
					(isFocus ? -2.2 : 0) +
					(st === "alert" && !reducedMotion ? Math.sin(tick * 6 + i) * 0.9 : 0);
				const mz = m.basePos[2] + m.explodeVec[2] * explode;

				const bbox = pushBox(
					queue,
					mx,
					my,
					mz,
					m.size[0],
					m.size[1],
					m.size[2],
					pal,
					bobY,
					{
						highlight: isFocus,
						moduleKey: m.key,
						edge: pal.edge,
					},
				);

				// Accent core cap on top of alert/selected voxel module
				pushBox(
					queue,
					mx,
					my - m.size[1] * 0.5 - 2,
					mz,
					Math.max(6, m.size[0] * 0.48),
					3,
					Math.max(6, m.size[2] * 0.48),
					{
						top: pal.edge,
						left: pal.glow,
						right: pal.left,
					},
					bobY,
					{ edge: isFocus ? "#ffffff" : "#050911" },
				);

				moduleAnchors[m.key] = {
					world: [mx, my, mz],
					screen: project(mx, my, mz, bobY),
					bbox: bbox,
					state: st,
					spec: m,
				};
			}

			// Depth sort painter's algorithm (back to front)
			queue.sort(function (a, b) {
				if (a.isGlass !== b.isGlass) return a.isGlass ? 1 : -1;
				return a.depth - b.depth;
			});

			for (let i = 0; i < queue.length; i++) {
				const f = queue[i];
				poly(pctx, f.pts, f.fill, f.stroke, f.lineW);
			}

			// Animated data trace pulses from Persistence/Drops/Extensions -> Network
			const netWorld = moduleAnchors.network_snapshot.world;
			["persistence", "suspicious_drops", "browser_extensions"].forEach(
				function (srcKey, idx) {
					const src = moduleAnchors[srcKey];
					const dst = moduleAnchors.network_snapshot;
					const t = (tick * 0.55 + idx * 0.33) % 1;
					const pxw = src.world[0] + (netWorld[0] - src.world[0]) * t;
					const pyw = src.world[1] + (netWorld[1] - src.world[1]) * t;
					const pzw = src.world[2] + (netWorld[2] - src.world[2]) * t;
					const sp = project(pxw, pyw, pzw, bobY);
					const col = PALETTES[src.state].glow;

					pctx.strokeStyle = "rgba(34,211,238,0.18)";
					pctx.lineWidth = 1;
					pctx.beginPath();
					pctx.moveTo(Math.round(src.screen.x), Math.round(src.screen.y));
					pctx.lineTo(Math.round(dst.screen.x), Math.round(dst.screen.y));
					pctx.stroke();

					pctx.fillStyle = col;
					pctx.fillRect(Math.round(sp.x) - 1, Math.round(sp.y) - 1, 3, 3);
				},
			);

			// Alert warning pixel sparks rising above any ALERT module
			if (!reducedMotion) {
				MODULE_SPECS.forEach(function (m, idx) {
					const info = moduleAnchors[m.key];
					if (info.state === "alert") {
						const p1 = (tick * 1.1 + idx * 0.27) % 1;
						const p2 = (tick * 1.1 + idx * 0.27 + 0.5) % 1;
						[p1, p2].forEach(function (f) {
							const sp = project(
								info.world[0] + Math.sin(tick * 4 + f * 6) * 4,
								info.world[1] - 12 - f * 12,
								info.world[2],
								bobY,
							);
							pctx.fillStyle = f < 0.7 ? "#fb7185" : "#ffe4e6";
							pctx.fillRect(Math.round(sp.x), Math.round(sp.y), 2, 2);
						});
					}
				});
			}

			// Sweeping X-Ray scanline beam
			if (!reducedMotion) {
				const beamFrac = (tick * 0.28) % 1;
				const beamY = Math.round(ph * 0.16 + beamFrac * ph * 0.68);
				pctx.fillStyle = "rgba(34,211,238,0.08)";
				pctx.fillRect(0, beamY - 4, pw, 8);
				pctx.fillStyle = "rgba(103,232,249,0.28)";
				pctx.fillRect(0, beamY, pw, 1);
			}

			// Draw Crisp High-DPI HUD Labels & Hitboxes
			hctx.clearRect(0, 0, cw, ch);
			if ("direction" in hctx) hctx.direction = "ltr";
			hitBoxes = [];

			const scaleX = cw / pw;
			const scaleY = ch / ph;

			MODULE_SPECS.forEach(function (m) {
				const info = moduleAnchors[m.key];
				const st = info.state;
				const pal = PALETTES[st] || PALETTES.idle;
				const isFocus = hoveredKey === m.key || selectedKey === m.key;

				const modX = info.screen.x * scaleX;
				const modY = info.screen.y * scaleY;

				// Pill anchor coordinates
				const pillNorm = project(
					m.labelAnchor[0] * (0.94 + explode * 0.12),
					m.labelAnchor[1] * (0.88 + explode * 0.12),
					m.labelAnchor[2] * 0.65,
					bobY * 0.35,
				);
				const padEdge = cw < 460 ? 58 : 74;
				let lx = Math.max(padEdge, Math.min(cw - padEdge, pillNorm.x * scaleX));
				let ly = Math.max(30, Math.min(ch - 56, pillNorm.y * scaleY));

				// Leader line from voxel module to crisp badge
				hctx.strokeStyle = isFocus ? "#ffffff" : pal.glow;
				hctx.globalAlpha = isFocus ? 0.95 : 0.6;
				hctx.lineWidth = isFocus ? 2 : 1.25;
				hctx.beginPath();
				hctx.moveTo(modX, modY);
				hctx.lineTo(lx, ly);
				hctx.stroke();
				hctx.globalAlpha = 1;

				// Module center dot
				hctx.fillStyle = isFocus ? "#ffffff" : pal.glow;
				hctx.fillRect(modX - 3, modY - 3, 6, 6);

				// Badge pill
				const title = labels[m.key] || m.key;
				const badgeCount =
					counts[m.key] !== undefined ? String(counts[m.key]) : "—";
				const text =
					cw < 460 ? m.icon + " " + badgeCount : title + " · " + badgeCount;

				hctx.font =
					(isFocus ? "800 " : "700 ") +
					(cw < 460 ? "11px " : "12px ") +
					"'IBM Plex Sans Arabic', 'Cascadia Mono', ui-monospace, sans-serif";
				const tw = hctx.measureText(text).width;
				const bw = Math.round(tw + 18);
				const bh = 24;
				const bx = Math.round(lx - bw * 0.5);
				const by = Math.round(ly - bh * 0.5);

				// Brutalist hard drop shadow
				hctx.fillStyle = "#020617";
				hctx.fillRect(bx + 2, by + 2, bw, bh);

				hctx.fillStyle = isFocus ? pal.glow : "#0b1424";
				hctx.fillRect(bx, by, bw, bh);

				hctx.strokeStyle = isFocus ? "#ffffff" : pal.left;
				hctx.lineWidth = isFocus ? 2 : 1.5;
				hctx.strokeRect(bx + 0.5, by + 0.5, bw - 1, bh - 1);

				// Left status pip
				hctx.fillStyle = isFocus ? "#020617" : pal.glow;
				hctx.fillRect(bx + 5, by + 8, 5, 8);

				hctx.fillStyle = isFocus ? "#020617" : "#f1f5f9";
				hctx.textAlign = "center";
				hctx.textBaseline = "middle";
				hctx.fillText(
					text,
					Math.round(bx + bw * 0.5 + 3),
					Math.round(by + bh * 0.5 + 0.5),
				);

				hitBoxes.push({
					key: m.key,
					x1: bx,
					y1: by,
					x2: bx + bw,
					y2: by + bh,
					mx1: info.bbox.minX * scaleX - 6,
					my1: info.bbox.minY * scaleY - 6,
					mx2: info.bbox.maxX * scaleX + 6,
					my2: info.bbox.maxY * scaleY + 6,
				});
			});

			// Tiny corner status watermark inside HUD canvas
			hctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
			hctx.fillStyle = "rgba(148,163,184,0.85)";
			hctx.textAlign = "left";
			hctx.fillText(
				"CAM:" +
					camMode.toUpperCase() +
					"  EXP:" +
					Math.round(explode * 100) +
					"%",
				12,
				18,
			);
		}

		function loop() {
			tick += reducedMotion ? 0.008 : 0.022;
			drawFrame();
			rafId = requestAnimationFrame(loop);
		}

		function findKeyAt(clientX, clientY) {
			const rect = hudCanvas.getBoundingClientRect();
			const x = clientX - rect.left;
			const y = clientY - rect.top;
			// Check label pills first for effortless clicking
			for (let i = hitBoxes.length - 1; i >= 0; i--) {
				const hb = hitBoxes[i];
				if (x >= hb.x1 && x <= hb.x2 && y >= hb.y1 && y <= hb.y2) return hb.key;
			}
			for (let i = hitBoxes.length - 1; i >= 0; i--) {
				const hb = hitBoxes[i];
				if (x >= hb.mx1 && x <= hb.mx2 && y >= hb.my1 && y <= hb.my2)
					return hb.key;
			}
			return null;
		}

		hudCanvas.addEventListener("pointerdown", function (e) {
			dragging = true;
			dragMoved = false;
			dragStartX = e.clientX;
			dragStartY = e.clientY;
			hudCanvas.setPointerCapture(e.pointerId);
		});

		hudCanvas.addEventListener("pointermove", function (e) {
			if (dragging) {
				const dx = e.clientX - dragStartX;
				const dy = e.clientY - dragStartY;
				if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
					dragMoved = true;
					camMode = "custom";
					targetYaw += dx * 0.008;
					targetPitch = Math.max(
						0.16,
						Math.min(1.22, targetPitch + dy * 0.006),
					);
					dragStartX = e.clientX;
					dragStartY = e.clientY;
				}
				return;
			}
			const k = findKeyAt(e.clientX, e.clientY);
			hoveredKey = k;
			hudCanvas.style.cursor = k ? "pointer" : "grab";
		});

		hudCanvas.addEventListener("pointerup", function (e) {
			if (dragging && !dragMoved) {
				const k = findKeyAt(e.clientX, e.clientY);
				if (k) {
					selectedKey = k;
					onSelect(k);
				}
			}
			dragging = false;
		});

		hudCanvas.addEventListener("pointerleave", function () {
			hoveredKey = null;
			dragging = false;
		});

		window.addEventListener("resize", resize);
		resize();
		rafId = requestAnimationFrame(loop);

		return {
			setCamera: function (mode) {
				const p = CAMERA_PRESETS[mode];
				if (!p) return;
				camMode = mode;
				targetYaw = p.yaw;
				targetPitch = p.pitch;
				targetZoom = p.zoom;
			},
			setExplode: function (val) {
				targetExplode = Math.max(0, Math.min(1, Number(val) || 0));
			},
			setSelected: function (key) {
				selectedKey = key;
			},
			updateData: function (nextStates, nextCounts, nextLabels) {
				if (nextStates) Object.assign(states, nextStates);
				if (nextCounts) Object.assign(counts, nextCounts);
				if (nextLabels) Object.assign(labels, nextLabels);
			},
			resize: resize,
			destroy: function () {
				cancelAnimationFrame(rafId);
				window.removeEventListener("resize", resize);
			},
		};
	}

	window.CleanRoomVoxelEngine = {
		createEngine: createEngine,
		MODULE_SPECS: MODULE_SPECS,
	};
})();
