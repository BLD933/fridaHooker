#!/usr/bin/env python3
"""Live Web Canvas Pool Simulator Dashboard.

Streams real-time table state, 360° aim trajectory, and exact engine pot predictions
over WebSocket to a high-FPS interactive HTML5 <canvas> browser UI.

Usage:
    python3 game/web_radar.py [--port 8080] [--host 0.0.0.0]
"""
import argparse
import asyncio
import json
import math
import os
import sys
import threading
import time

from aiohttp import web

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game.aim_solver import (
    evaluate_shot, judge_shot, POCKETS, solve_pocket, solve_best_pocket
)
from game.shot_state import raw_to_launch_speed, DEFAULT_K_BASE
from game.live_radar import (
    LiveHUD, RackWatcher, EngineSampler, ExactVerifier, TouchListener,
    exact_shot_key
)

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>8BP Live Radar Canvas</title>
<style>
  :root {
    --bg: #0d1117;
    --felt: #0c5a34;
    --rail: #4a2c11;
    --rail-border: #2c1a0a;
    --text: #c9d1d9;
    --accent: #58a6ff;
    --green: #2ea043;
    --yellow: #d29922;
    --red: #f85149;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
    display: flex;
    flex-direction: column;
    align-items: center;
    min-height: 100vh;
    padding: 12px;
    overflow-x: hidden;
  }
  header {
    width: 100%;
    max-width: 1100px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
    padding: 6px 14px;
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
  }
  .title { font-weight: bold; color: #f0f6fc; font-size: 1.1rem; }
  .badge {
    padding: 3px 8px;
    border-radius: 12px;
    font-size: 0.8rem;
    font-weight: 600;
  }
  .badge.connected { background: rgba(46,160,67,0.2); color: var(--green); border: 1px solid var(--green); }
  .badge.disconnected { background: rgba(248,81,73,0.2); color: var(--red); border: 1px solid var(--red); }
  .solver-bar {
    width: 100%;
    max-width: 1100px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    margin-bottom: 8px;
    padding: 8px 14px;
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    font-size: 0.85rem;
  }
  .solver-title { font-weight: bold; color: #58a6ff; display: flex; align-items: center; gap: 4px; }
  .solver-control { display: flex; align-items: center; gap: 6px; }
  .solver-select {
    background: #21262d;
    color: #f0f6fc;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 4px 8px;
    font-size: 0.85rem;
    cursor: pointer;
  }
  .solver-btn {
    background: #238636;
    color: #fff;
    border: none;
    border-radius: 6px;
    padding: 5px 12px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s;
  }
  .solver-btn:hover { background: #2ea043; }
  .solver-status {
    flex-grow: 1;
    font-size: 0.82rem;
    color: #8b949e;
  }
  .canvas-container {
    width: 100%;
    max-width: 1100px;
    position: relative;
    box-shadow: 0 10px 30px rgba(0,0,0,0.7);
    border-radius: 10px;
    overflow: hidden;
    margin-bottom: 10px;
  }
  canvas {
    width: 100%;
    height: auto;
    display: block;
    background: #000;
  }
  .stats-grid {
    width: 100%;
    max-width: 1100px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 8px;
  }
  .card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 10px 14px;
  }
  .card-label { font-size: 0.75rem; text-transform: uppercase; color: #8b949e; margin-bottom: 4px; }
  .card-val { font-size: 1.1rem; font-weight: bold; color: #f0f6fc; }
  .card-sub { font-size: 0.8rem; color: #8b949e; margin-top: 2px; }
  .verdict-pot { color: #3fb950; }
  .verdict-miss { color: #f0883e; }
  .verdict-none { color: #8b949e; }
  .spin-card {
    display: flex;
    flex-direction: column;
  }
  .spin-wrapper {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-top: 4px;
  }
  #spinCanvas {
    width: 80px;
    height: 80px;
    background: transparent;
    cursor: crosshair;
    border-radius: 50%;
    box-shadow: 0 4px 12px rgba(0,0,0,0.4);
    touch-action: none;
  }
  .spin-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .spin-reset-btn {
    margin-top: 4px;
    padding: 3px 8px;
    background: #21262d;
    border: 1px solid #30363d;
    color: #c9d1d9;
    border-radius: 4px;
    font-size: 0.72rem;
    cursor: pointer;
    align-self: flex-start;
  }
  .spin-reset-btn:hover {
    background: #30363d;
    color: #f0f6fc;
  }
  .legend {
    width: 100%;
    max-width: 1100px;
    margin-top: 8px;
    font-size: 0.8rem;
    color: #8b949e;
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
    justify-content: center;
  }
  .legend-item { display: flex; align-items: center; gap: 6px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
</style>
</head>
<body>
  <header>
    <div class="title">🎱 8BP Live Radar Canvas</div>
    <div id="statusBadge" class="badge disconnected">Connecting...</div>
  </header>

  <div class="solver-bar">
    <div class="solver-title">🎯 Pocket Path Solver:</div>
    <div class="solver-control">
      <label>Ball:
        <select id="solverBallSelect" class="solver-select" onchange="onSolverChange()">
          <option value="1">Ball #1</option>
        </select>
      </label>
    </div>
    <div class="solver-control">
      <label>Into Pocket:
        <select id="solverPocketSelect" class="solver-select" onchange="onSolverChange()">
          <option value="TL">Top-Left (TL)</option>
          <option value="TM">Top-Middle (TM)</option>
          <option value="TR" selected>Top-Right (TR)</option>
          <option value="BL">Bottom-Left (BL)</option>
          <option value="BM">Bottom-Middle (BM)</option>
          <option value="BR">Bottom-Right (BR)</option>
        </select>
      </label>
    </div>
    <div class="solver-control">
      <label style="cursor: pointer;"><input type="checkbox" id="solverBankCheck" checked onchange="onSolverChange()"> 1-Cushion Bank</label>
    </div>
    <div id="solverResultText" class="solver-status">No target</div>
    <button id="applyAimBtn" class="solver-btn" style="display:none;" onclick="applySolverAim()">⚡ Aim This Shot</button>
  </div>

  <div class="canvas-container">
    <canvas id="tableCanvas" width="1280" height="640"></canvas>
  </div>

  <div class="stats-grid">
    <div class="card">
      <div class="card-label">Verdict</div>
      <div id="verdictText" class="card-val verdict-none">Waiting...</div>
      <div id="verdictWhy" class="card-sub">-</div>
    </div>
    <div class="card">
      <div class="card-label">Aim & Power</div>
      <div id="aimText" class="card-val">0.0°</div>
      <div id="speedText" class="card-sub">Launch: 0.0 u/s (0%)</div>
    </div>
    <div class="card">
      <div class="card-label">Target & Pocket</div>
      <div id="targetText" class="card-val">No target</div>
      <div id="cutText" class="card-sub">Cut: 0.0°</div>
      <div id="marginText" class="card-sub" style="color: #58a6ff; font-weight: 500;">Tolerance: -</div>
    </div>
    <div class="card">
      <div class="card-label">Exact Engine Fork</div>
      <div id="engineText" class="card-val">-</div>
      <div id="engineSub" class="card-sub">Awaiting stable aim</div>
    </div>
    <div class="card spin-card">
      <div class="card-label">English Spin (Drag dot to test)</div>
      <div class="spin-wrapper">
        <canvas id="spinCanvas" width="80" height="80"></canvas>
        <div class="spin-info">
          <div id="spinText" class="card-val" style="font-size: 0.95rem;">Center</div>
          <div id="spinCoord" class="card-sub">X: +0.00 | Y: +0.00</div>
          <button id="resetSpinBtn" class="spin-reset-btn" onclick="resetSpin()">Reset to Center</button>
        </div>
      </div>
    </div>
  </div>

  <div class="legend">
    <div class="legend-item"><span class="dot" style="background:#00f0ff;"></span> Cue Path</div>
    <div class="legend-item"><span class="dot" style="background:rgba(46,204,113,0.5); border: 1px dashed #2ecc71;"></span> Pocket Cone (Margin)</div>
    <div class="legend-item"><span class="dot" style="background:#2ecc71;"></span> Direct Pot</div>
    <div class="legend-item"><span class="dot" style="background:#f39c12;"></span> Target Roll & Stop</div>
    <div class="legend-item"><span class="dot" style="background:#e056fd;"></span> Cue Deflection & Stop</div>
    <div class="legend-item"><span class="dot" style="background:#3498db;"></span> Cushion Bank</div>
    <div class="legend-item"><span class="dot" style="border: 1.5px dashed #fff; background: rgba(255,255,255,0.4);"></span> Ghost Ball Rest Spot</div>
  </div>

<script>
const canvas = document.getElementById('tableCanvas');
const ctx = canvas.getContext('2d');

const TABLE_W = 254.0;
const TABLE_H = 127.0;
const HL = 127.0;
const HW = 63.5;
const R_BALL = 3.80048;

const BALL_COLORS = {
  0: '#ffffff',
  1: '#f1c40f', 2: '#2980b9', 3: '#e74c3c', 4: '#8e44ad',
  5: '#e67e22', 6: '#27ae60', 7: '#795548', 8: '#111111',
  9: '#f1c40f', 10: '#2980b9', 11: '#e74c3c', 12: '#8e44ad',
  13: '#e67e22', 14: '#27ae60', 15: '#795548'
};

const POCKETS = {
  'TL': [-HL + R_BALL, HW - R_BALL],
  'TR': [HL - R_BALL, HW - R_BALL],
  'BL': [-HL + R_BALL, -HW + R_BALL],
  'BR': [HL - R_BALL, -HW + R_BALL],
  'TM': [0.0, HW - R_BALL],
  'BM': [0.0, -HW + R_BALL],
};

let latestState = null;

function worldToScreen(wx, wy) {
  const padX = 70;
  const padY = 50;
  const renderW = canvas.width - padX * 2;
  const renderH = canvas.height - padY * 2;
  const sx = padX + ((wx + HL) / TABLE_W) * renderW;
  const sy = padY + ((HW - wy) / TABLE_H) * renderH;
  return [sx, sy];
}

function screenToWorld(sx, sy) {
  const padX = 70;
  const padY = 50;
  const renderW = canvas.width - padX * 2;
  const renderH = canvas.height - padY * 2;
  const wx = ((sx - padX) / renderW) * TABLE_W - HL;
  const wy = HW - ((sy - padY) / renderH) * TABLE_H;
  return [wx, wy];
}

function scaleDist(d) {
  const renderW = canvas.width - 140;
  return (d / TABLE_W) * renderW;
}

function drawTable() {
  const [tlX, tlY] = worldToScreen(-HL, HW);
  const [brX, brY] = worldToScreen(HL, -HW);
  const w = brX - tlX;
  const h = brY - tlY;

  ctx.clearRect(0, 0, canvas.width, canvas.height);

  // Outer wood rail
  ctx.fillStyle = '#4a2c11';
  ctx.beginPath();
  ctx.roundRect(tlX - 35, tlY - 35, w + 70, h + 70, 16);
  ctx.fill();
  ctx.strokeStyle = '#2c1a0a';
  ctx.lineWidth = 4;
  ctx.stroke();

  // Green felt
  ctx.fillStyle = '#0c5a34';
  ctx.fillRect(tlX, tlY, w, h);

  // Cushion boundary line
  ctx.strokeStyle = '#0e7041';
  ctx.lineWidth = 3;
  ctx.strokeRect(tlX, tlY, w, h);

  // Head string baulk line
  const [hsX] = worldToScreen(-HL * 0.5, 0);
  ctx.beginPath();
  ctx.strokeStyle = 'rgba(255,255,255,0.12)';
  ctx.lineWidth = 1.5;
  ctx.moveTo(hsX, tlY);
  ctx.lineTo(hsX, brY);
  ctx.stroke();

  // Draw 6 pockets
  for (const [pname, [px, py]] of Object.entries(POCKETS)) {
    const [sx, sy] = worldToScreen(px, py);
    const radius = scaleDist(pname.includes('M') ? 6.8 : 8.5);

    ctx.beginPath();
    ctx.fillStyle = '#05070a';
    ctx.arc(sx, sy, radius, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = '#30363d';
    ctx.lineWidth = 2.5;
    ctx.stroke();
  }
}

function drawPocketCone(ev) {
  // Angular tolerance pocket acceptance cone (margin of error shading)
  if (!ev || ev.hit_type !== 'ball' || !ev.pocket || !ev.pocket_pos || !ev.target_pos) return;
  const [bx, by] = ev.target_pos;
  const [px, py] = ev.pocket_pos;
  const [bsx, bsy] = worldToScreen(bx, by);
  const [psx, psy] = worldToScreen(px, py);

  const dx = psx - bsx;
  const dy = psy - bsy;
  const dist = Math.hypot(dx, dy);
  if (dist < 10) return;

  const baseAngle = Math.atan2(dy, dx);
  const tolDeg = ev.tol_deg || 0;
  const errDeg = ev.err_deg || 0;
  const tolRad = (tolDeg * Math.PI) / 180.0;
  const isSafe = !!ev.potted || errDeg <= tolDeg;

  ctx.save();

  // 1. Acceptance cone sector
  ctx.beginPath();
  ctx.moveTo(bsx, bsy);
  ctx.arc(bsx, bsy, dist, baseAngle - tolRad, baseAngle + tolRad, false);
  ctx.closePath();
  ctx.fillStyle = isSafe ? 'rgba(46, 204, 113, 0.16)' : 'rgba(231, 76, 60, 0.13)';
  ctx.fill();

  // 2. Tolerance boundary dashed lines
  ctx.beginPath();
  ctx.setLineDash([4, 4]);
  ctx.moveTo(bsx, bsy);
  ctx.lineTo(bsx + dist * Math.cos(baseAngle - tolRad), bsy + dist * Math.sin(baseAngle - tolRad));
  ctx.moveTo(bsx, bsy);
  ctx.lineTo(bsx + dist * Math.cos(baseAngle + tolRad), bsy + dist * Math.sin(baseAngle + tolRad));
  ctx.strokeStyle = isSafe ? 'rgba(46, 204, 113, 0.7)' : 'rgba(231, 76, 60, 0.6)';
  ctx.lineWidth = 1.5;
  ctx.stroke();

  // 3. Center aim line to pocket
  ctx.beginPath();
  ctx.setLineDash([2, 4]);
  ctx.moveTo(bsx, bsy);
  ctx.lineTo(psx, psy);
  ctx.strokeStyle = 'rgba(255, 255, 255, 0.35)';
  ctx.lineWidth = 1;
  ctx.stroke();

  // 4. Pocket mouth aperture arc
  ctx.beginPath();
  ctx.setLineDash([]);
  ctx.arc(bsx, bsy, dist, baseAngle - tolRad, baseAngle + tolRad, false);
  ctx.strokeStyle = isSafe ? '#2ecc71' : '#e74c3c';
  ctx.lineWidth = 2.5;
  ctx.stroke();

  ctx.restore();
}

function drawTrace(trace, pottedSet, cueDeflect) {
  // The engine's own recorded path: one polyline per ball, drawn as a smoothed
  // curve so cushion bounces and cut-induced curvature are visible as curves
  // rather than as a straight line to a nominal pocket.
  if (!trace) return;

  const potted = pottedSet || {};

  for (const [bidStr, path] of Object.entries(trace)) {
    const bid = parseInt(bidStr);
    if (!path || path.length < 2) continue;

    const pts = path.map(p => worldToScreen(p[1], p[2]));

    const isCue = bid === 0;
    const didPot = potted[bid];
    let color = isCue ? '#ffd166' : '#7ee787';
    if (didPot) color = '#2ecc71';
    if (isCue) color = '#ffd166';

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0][0], pts[0][1]);

    // Quadratic smoothing through midpoints: the trace is a decimated polyline,
    // so raw lineTo shows the decimation as corners.
    if (pts.length > 2) {
      for (let i = 1; i < pts.length - 1; i++) {
        const mx = (pts[i][0] + pts[i + 1][0]) / 2;
        const my = (pts[i][1] + pts[i + 1][1]) / 2;
        ctx.quadraticCurveTo(pts[i][0], pts[i][1], mx, my);
      }
    }
    ctx.lineTo(pts[pts.length - 1][0], pts[pts.length - 1][1]);

    ctx.strokeStyle = color;
    ctx.lineWidth = isCue ? 3.5 : 2.5;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.globalAlpha = 0.95;
    if (didPot) {
      ctx.shadowColor = '#2ecc71';
      ctx.shadowBlur = 12;
    }
    ctx.stroke();
    ctx.restore();

    // Directional arrowheads every ~20% of the recorded path.
    const step = Math.max(1, Math.floor(pts.length / 5));
    ctx.save();
    ctx.fillStyle = color;
    for (let i = step; i < pts.length - 1; i += step) {
      const [ax, ay] = pts[i];
      const [bx2, by2] = pts[i + 1];
      const ang = Math.atan2(by2 - ay, bx2 - ax);
      ctx.beginPath();
      ctx.moveTo(bx2, by2);
      ctx.lineTo(bx2 - 9 * Math.cos(ang - 0.4), by2 - 9 * Math.sin(ang - 0.4));
      ctx.lineTo(bx2 - 9 * Math.cos(ang + 0.4), by2 - 9 * Math.sin(ang + 0.4));
      ctx.closePath();
      ctx.fill();
    }
    ctx.restore();

    // Rest marker and final position ghost ball
    const [ex, ey] = pts[pts.length - 1];
    ctx.save();
    ctx.beginPath();
    ctx.arc(ex, ey, isCue ? 5 : 4, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.globalAlpha = 0.6;
    ctx.fill();
    ctx.restore();

    if (!didPot) {
      drawGhostBall(path[path.length - 1][1], path[path.length - 1][2], bid, isCue, 0.7);
    }
  }
}

function drawGhostBall(wx, wy, bid, isCue = false, alpha = 0.65) {
  const [sx, sy] = worldToScreen(wx, wy);
  const r = scaleDist(R_BALL);

  ctx.save();
  ctx.beginPath();
  ctx.arc(sx, sy, r, 0, Math.PI * 2);

  ctx.globalAlpha = alpha;
  if (isCue || bid === 0) {
    ctx.fillStyle = 'rgba(255, 255, 255, 0.35)';
    ctx.fill();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = '#00f0ff';
    ctx.lineWidth = 2;
    ctx.shadowColor = '#00f0ff';
    ctx.shadowBlur = 6;
    ctx.stroke();

    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold ' + Math.round(r * 0.7) + 'px sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('C', sx, sy);
  } else {
    const ballColor = BALL_COLORS[bid] || '#ffffff';
    ctx.fillStyle = ballColor;
    ctx.fill();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.9)';
    ctx.lineWidth = 2;
    ctx.shadowColor = ballColor;
    ctx.shadowBlur = 8;
    ctx.stroke();

    // Center number
    ctx.beginPath();
    ctx.arc(sx, sy, r * 0.45, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.9)';
    ctx.fill();

    ctx.fillStyle = '#000000';
    ctx.font = 'bold ' + Math.round(r * 0.6) + 'px sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(bid.toString(), sx, sy + 0.5);
  }
  ctx.restore();
}

function drawBall(b, bid) {
  const [sx, sy] = worldToScreen(b.x, b.y);
  const r = scaleDist(R_BALL);

  ctx.save();
  ctx.beginPath();
  ctx.arc(sx, sy, r, 0, Math.PI * 2);

  if (bid === 0) {
    // Cue ball
    ctx.fillStyle = '#ffffff';
    ctx.fill();
    ctx.strokeStyle = '#c0c0c0';
    ctx.lineWidth = 1.5;
    ctx.stroke();
  } else if (bid <= 8) {
    // Solid ball
    ctx.fillStyle = BALL_COLORS[bid] || '#ffffff';
    ctx.fill();
    ctx.strokeStyle = 'rgba(0,0,0,0.3)';
    ctx.lineWidth = 1;
    ctx.stroke();
  } else {
    // Striped ball
    ctx.fillStyle = '#ffffff';
    ctx.fill();
    ctx.save();
    ctx.clip();
    ctx.fillStyle = BALL_COLORS[bid] || '#ffffff';
    ctx.fillRect(sx - r, sy - r * 0.45, r * 2, r * 0.9);
    ctx.restore();
    ctx.strokeStyle = 'rgba(0,0,0,0.3)';
    ctx.lineWidth = 1;
    ctx.stroke();
  }

  // Number circle & text for balls 1-15
  if (bid > 0) {
    ctx.beginPath();
    ctx.arc(sx, sy, r * 0.45, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255,255,255,0.85)';
    ctx.fill();

    ctx.fillStyle = '#000000';
    ctx.font = 'bold ' + Math.round(r * 0.6) + 'px sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(bid.toString(), sx, sy + 0.5);
  }
  ctx.restore();
}

function drawSolvedPath(sol) {
  if (!sol || !sol.possible) return;
  const rack = latestState && latestState.rack ? latestState.rack : null;
  const cue = rack ? rack[0] : null;
  const target = rack ? rack[sol.target_ball] : null;
  if (!cue || !target) return;

  const [cx, cy] = worldToScreen(cue.x, cue.y);
  const [gx, gy] = worldToScreen(sol.ghost_ball[0], sol.ghost_ball[1]);
  const [bx, by] = worldToScreen(target.x, target.y);
  const pPos = POCKETS[sol.pocket];
  if (!pPos) return;
  const [px, py] = worldToScreen(pPos[0], pPos[1]);

  ctx.save();

  // 1. Dotted cue line to solved ghost ball
  ctx.beginPath();
  ctx.setLineDash([6, 6]);
  ctx.moveTo(cx, cy);
  ctx.lineTo(gx, gy);
  ctx.strokeStyle = '#00f0ff';
  ctx.lineWidth = 2.5;
  ctx.stroke();

  // 2. Solved Ghost Ball circle outline
  const r = scaleDist(R_BALL);
  ctx.beginPath();
  ctx.arc(gx, gy, r, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(0, 240, 255, 0.22)';
  ctx.fill();
  ctx.setLineDash([3, 3]);
  ctx.strokeStyle = '#00f0ff';
  ctx.lineWidth = 2;
  ctx.shadowColor = '#00f0ff';
  ctx.shadowBlur = 8;
  ctx.stroke();

  // 3. Object ball path
  if (sol.type === 'bank' && sol.bank_point) {
    const [kx, ky] = worldToScreen(sol.bank_point[0], sol.bank_point[1]);
    ctx.beginPath();
    ctx.setLineDash([]);
    ctx.moveTo(bx, by);
    ctx.lineTo(kx, ky);
    ctx.strokeStyle = '#f39c12';
    ctx.lineWidth = 3;
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(kx, ky);
    ctx.lineTo(px, py);
    ctx.strokeStyle = '#2ecc71';
    ctx.lineWidth = 3.5;
    ctx.shadowColor = '#2ecc71';
    ctx.shadowBlur = 10;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(kx, ky, 6, 0, Math.PI * 2);
    ctx.fillStyle = '#f39c12';
    ctx.fill();
  } else {
    ctx.beginPath();
    ctx.setLineDash([]);
    ctx.moveTo(bx, by);
    ctx.lineTo(px, py);
    ctx.strokeStyle = '#2ecc71';
    ctx.lineWidth = 3.5;
    ctx.shadowColor = '#2ecc71';
    ctx.shadowBlur = 12;
    ctx.stroke();
  }

  ctx.restore();
}

function renderFrame() {
  drawTable();

  if (!latestState) {
    requestAnimationFrame(renderFrame);
    return;
  }

  const rack = latestState.rack || {};
  const ev = latestState.eval || {};
  const exact = latestState.exact || null;
  const cue = rack[0];

  // The engine's recorded path takes precedence: it is what the balls will
  // actually do.  The analytic rays below stay as the pre-verification
  // placeholder (they are instant; the fork takes ~600 ms).
  const hasTrace = !!(exact && exact.ok && exact.trace);
  if (hasTrace) {
    const pottedSet = {};
    for (const p of (exact.potted || [])) pottedSet[p] = true;
    drawTrace(exact.trace, pottedSet);
  }

  // Draw angular tolerance pocket acceptance cone (margin of error shading)
  if (ev && ev.hit_type === 'ball') {
    drawPocketCone(ev);
  }

  // Draw balls
  for (const [bidStr, b] of Object.entries(rack)) {
    const bid = parseInt(bidStr);
    if (b.state === 1) {
      drawBall(b, bid);
    }
  }

  // Draw specific pocket solution path if active
  if (latestState && latestState.solved_pocket) {
    drawSolvedPath(latestState.solved_pocket);
  }

  // Draw trajectory paths (real-time analytic physics for active angle & power)
  if (cue && ev && !hasTrace) {
    // 1. Draw Cue Ball Path
    if (ev.cue_path && ev.cue_path.length >= 2) {
      ctx.save();
      ctx.beginPath();
      const [s0x, s0y] = worldToScreen(ev.cue_path[0][0], ev.cue_path[0][1]);
      ctx.moveTo(s0x, s0y);
      for (let i = 1; i < ev.cue_path.length; i++) {
        const [spx, spy] = worldToScreen(ev.cue_path[i][0], ev.cue_path[i][1]);
        ctx.lineTo(spx, spy);
      }
      ctx.strokeStyle = '#00f0ff';
      ctx.lineWidth = 3;
      ctx.shadowColor = '#00f0ff';
      ctx.shadowBlur = 8;
      ctx.stroke();
      ctx.restore();
    }

    if (ev.hit_type === 'ball') {
      const reached = ev.cue_stop && (
        Math.hypot(ev.cue_stop[0] - cue.x, ev.cue_stop[1] - cue.y) >= (ev.dist - 1.0)
      );

      if (reached && ev.hit_point) {
        // Ghost ball outline at impact contact spot
        const [hx, hy] = worldToScreen(ev.hit_point[0], ev.hit_point[1]);
        const r = scaleDist(R_BALL);
        ctx.save();
        ctx.beginPath();
        ctx.arc(hx, hy, r, 0, Math.PI * 2);
        ctx.setLineDash([3, 3]);
        ctx.strokeStyle = 'rgba(255, 255, 255, 0.7)';
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.restore();

        // 2. Target ball path to its exact rest position or pocket
        if (ev.target_path && ev.target_path.length >= 2) {
          ctx.save();
          ctx.beginPath();
          const [t0x, t0y] = worldToScreen(ev.target_path[0][0], ev.target_path[0][1]);
          ctx.moveTo(t0x, t0y);
          for (let i = 1; i < ev.target_path.length; i++) {
            const [tpx, tpy] = worldToScreen(ev.target_path[i][0], ev.target_path[i][1]);
            ctx.lineTo(tpx, tpy);
          }
          ctx.strokeStyle = ev.potted ? '#2ecc71' : '#f39c12';
          ctx.lineWidth = ev.potted ? 3.5 : 2.5;
          if (ev.potted) {
            ctx.shadowColor = '#2ecc71';
            ctx.shadowBlur = 10;
          }
          ctx.stroke();
          ctx.restore();

          // Target ball ghost ball at its EXACT stopping position
          if (ev.target_stop && !ev.potted) {
            drawGhostBall(ev.target_stop[0], ev.target_stop[1], ev.target_ball, false, 0.75);
          }
        }

        // 3. Cue deflection path to its exact rest position
        if (ev.cue_deflect_path && ev.cue_deflect_path.length >= 2) {
          ctx.save();
          ctx.beginPath();
          const [d0x, d0y] = worldToScreen(ev.cue_deflect_path[0][0], ev.cue_deflect_path[0][1]);
          ctx.moveTo(d0x, d0y);
          for (let i = 1; i < ev.cue_deflect_path.length; i++) {
            const [dpx, dpy] = worldToScreen(ev.cue_deflect_path[i][0], ev.cue_deflect_path[i][1]);
            ctx.lineTo(dpx, dpy);
          }
          ctx.strokeStyle = '#e056fd';
          ctx.lineWidth = 2.5;
          ctx.setLineDash([5, 5]);
          ctx.shadowColor = '#e056fd';
          ctx.shadowBlur = 6;
          ctx.stroke();
          ctx.restore();
        }
      }

      // Draw Cue ball ghost ball at its EXACT resting position for this power
      if (ev.cue_stop) {
        drawGhostBall(ev.cue_stop[0], ev.cue_stop[1], 0, true, 0.75);
      }
    } else if (ev.hit_type === 'cushion') {
      // Draw Cue ball ghost ball at its EXACT resting position after cushion bounce
      if (ev.cue_stop) {
        drawGhostBall(ev.cue_stop[0], ev.cue_stop[1], 0, true, 0.75);
      }
    }
  }

  requestAnimationFrame(renderFrame);
}

function updateUI(s) {
  const vElem = document.getElementById('verdictText');
  const vWhy = document.getElementById('verdictWhy');
  if (s.verdict) {
    vElem.innerText = s.verdict.headline || 'NO VERDICT';
    vElem.className = 'card-val ' + (s.verdict.verdict === 'pot' ? 'verdict-pot' : 'verdict-miss');
    vWhy.innerText = s.verdict.why || '-';
  }

  document.getElementById('aimText').innerText = (s.angle != null ? s.angle.toFixed(1) : '0.0') + '°';
  const speed = s.launch_speed != null ? s.launch_speed.toFixed(1) : '0.0';
  const pct = s.raw_power != null ? (s.raw_power * 100.0).toFixed(0) : '0';
  document.getElementById('speedText').innerText = `Launch: ${speed} u/s (${pct}%)`;

  const ev = s.eval || {};
  if (ev.hit_type === 'ball') {
    const pot = ev.potted ? ' [★ POT]' : '';
    document.getElementById('targetText').innerText = `Ball ${ev.target_ball} → ${ev.pocket || 'NONE'}${pot}`;
    let stopStr = '';
    if (ev.target_stop && !ev.potted) {
      stopStr = ` | Stop: (${ev.target_stop[0].toFixed(1)}, ${ev.target_stop[1].toFixed(1)})`;
    }
    document.getElementById('cutText').innerText = `Cut: ${ev.cut_deg?.toFixed(1) || 0}°${stopStr}`;
  } else if (ev.hit_type === 'cushion') {
    document.getElementById('targetText').innerText = `Rail: ${ev.wall || 'WALL'}`;
    const stopStr = ev.cue_stop ? ` | Stop: (${ev.cue_stop[0].toFixed(1)}, ${ev.cue_stop[1].toFixed(1)})` : '';
    document.getElementById('cutText').innerText = `Bank Bounce${stopStr}`;
  } else {
    document.getElementById('targetText').innerText = 'Open table';
    const stopStr = ev.cue_stop ? `Cue Stop: (${ev.cue_stop[0].toFixed(1)}, ${ev.cue_stop[1].toFixed(1)})` : '-';
    document.getElementById('cutText').innerText = stopStr;
  }

  const marginElem = document.getElementById('marginText');
  if (marginElem) {
    if (ev.hit_type === 'ball' && ev.pocket && ev.tol_deg != null) {
      const err = ev.err_deg != null ? ev.err_deg.toFixed(1) : '0.0';
      const tol = ev.tol_deg.toFixed(1);
      const safe = !!ev.potted || (ev.err_deg != null && ev.err_deg <= ev.tol_deg);
      marginElem.innerHTML = `Margin: ±${tol}° | Err: ${err}° <span style="color:${safe ? '#3fb950' : '#f85149'}; font-weight:bold;">[${safe ? 'SAFE' : 'WIDE'}]</span>`;
    } else {
      marginElem.innerText = 'Tolerance: -';
    }
  }

  if (s.exact && s.exact.ok) {
    const p = s.exact.potted && s.exact.potted.length ? `POTTED [${s.exact.potted.join(',')}]` : 'NO POT';
    document.getElementById('engineText').innerText = `${p} (${s.exact.ticks} ticks)`;
    const source = s.exact.tolerance_hit ? 'instant cone cache (<1ms)' : (s.exact.cached ? 'cached (<1ms)' : `${s.exact.total_ms}ms fork oracle`);
    document.getElementById('engineSub').innerText = source;
  }
  if (s.rack) {
    updateBallSelect(s.rack);
  }
  updateSolverUI(s.solved_pocket);
  drawSpin(s.english || [0, 0]);
}

function updateBallSelect(rack) {
  const sel = document.getElementById('solverBallSelect');
  if (!sel) return;
  const curVal = sel.value;
  const activeBids = Object.keys(rack || {}).map(Number).filter(b => b > 0 && rack[b].state === 1).sort((a,b) => a - b);
  const existing = Array.from(sel.options).map(o => Number(o.value));
  if (existing.join(',') !== activeBids.join(',')) {
    sel.innerHTML = '';
    for (const bid of activeBids) {
      const opt = document.createElement('option');
      opt.value = bid.toString();
      opt.innerText = `Ball #${bid}`;
      sel.appendChild(opt);
    }
    if (activeBids.includes(Number(curVal))) {
      sel.value = curVal;
    } else if (activeBids.length > 0) {
      sel.value = activeBids[0].toString();
      onSolverChange();
    }
  }
}

function updateSolverUI(sol) {
  const resElem = document.getElementById('solverResultText');
  const applyBtn = document.getElementById('applyAimBtn');
  if (!resElem || !applyBtn) return;
  if (!sol) {
    resElem.innerText = 'Select target ball and pocket';
    applyBtn.style.display = 'none';
    return;
  }
  if (sol.possible) {
    const typeLabel = sol.type === 'bank' ? `[1-RAIL BANK (${sol.bank_rail})]` : '[DIRECT POT]';
    resElem.innerHTML = `Ball <b>#${sol.target_ball}</b> → <b>${sol.pocket}</b>: Aim <b style="color:#00f0ff;">${sol.angle.toFixed(1)}°</b> | Pwr <b>${sol.power_hud.toFixed(0)}</b> (${sol.launch_speed.toFixed(0)} u/s) | Cut <b>${sol.cut_deg.toFixed(1)}°</b> <span style="color:#2ecc71;font-weight:bold;">${typeLabel}</span>`;
    applyBtn.style.display = 'inline-block';
  } else {
    resElem.innerHTML = `Ball <b>#${sol.target_ball}</b> → <b>${sol.pocket}</b>: <span style="color:#f85149;">No path (${sol.status})</span>`;
    applyBtn.style.display = 'none';
  }
}

function onSolverChange() {
  const ballElem = document.getElementById('solverBallSelect');
  const pocketElem = document.getElementById('solverPocketSelect');
  const bankElem = document.getElementById('solverBankCheck');
  if (!ballElem || !pocketElem) return;
  const ball = parseInt(ballElem.value || '1');
  const pocket = pocketElem.value || 'TR';
  const allowBank = bankElem ? bankElem.checked : true;
  if (spinWS && spinWS.readyState === 1) {
    spinWS.send(JSON.stringify({
      op: 'select_target',
      ball: ball,
      pocket: pocket,
      allow_bank: allowBank
    }));
  }
}

function applySolverAim() {
  if (!latestState || !latestState.solved_pocket) return;
  const sol = latestState.solved_pocket;
  if (!sol.possible) return;
  if (spinWS && spinWS.readyState === 1) {
    spinWS.send(JSON.stringify({
      op: 'apply_solution',
      angle: sol.angle,
      power: sol.power_hud
    }));
  }
}

// Table canvas click handler for selecting balls and pockets
canvas.addEventListener('click', (e) => {
  const rect = canvas.getBoundingClientRect();
  const sx = (e.clientX - rect.left) / rect.width * canvas.width;
  const sy = (e.clientY - rect.top) / rect.height * canvas.height;
  const [wx, wy] = screenToWorld(sx, sy);

  // 1. Check if clicked near a pocket (<14 units)
  for (const [pname, [px, py]] of Object.entries(POCKETS)) {
    if (Math.hypot(wx - px, wy - py) < 14.0) {
      const pSel = document.getElementById('solverPocketSelect');
      if (pSel) {
        pSel.value = pname;
        onSolverChange();
      }
      return;
    }
  }

  // 2. Check if clicked near a ball (<7 units)
  if (latestState && latestState.rack) {
    for (const [bidStr, b] of Object.entries(latestState.rack)) {
      const bid = parseInt(bidStr);
      if (bid !== 0 && b.state === 1) {
        if (Math.hypot(wx - b.x, wy - b.y) < 7.0) {
          const bSel = document.getElementById('solverBallSelect');
          if (bSel) {
            bSel.value = bid.toString();
            onSolverChange();
          }
          return;
        }
      }
    }
  }
});

// ---- English spin widget -------------------------------------------------
// Dragging the dot sends {"op":"english","x":..,"y":..} to the server, which
// routes it to LiveHUD.nudge_english. The dot is drawn from state each frame,
// so it also tracks the spin the player sets on the PHONE.
const spinCanvas = document.getElementById('spinCanvas');
const spinCtx = spinCanvas.getContext('2d');
let spinWS = null;

function drawSpin(english) {
  const [ex, ey] = english;
  const w = spinCanvas.width, h = spinCanvas.height;
  const cx = w / 2, cy = h / 2, r = Math.min(w, h) / 2 - 4;
  spinCtx.clearRect(0, 0, w, h);

  spinCtx.beginPath();
  spinCtx.arc(cx, cy, r, 0, Math.PI * 2);
  spinCtx.fillStyle = '#f8f8f8';
  spinCtx.fill();
  spinCtx.strokeStyle = '#8b949e';
  spinCtx.lineWidth = 2;
  spinCtx.stroke();

  spinCtx.beginPath();
  spinCtx.arc(cx, cy, r * 0.55, 0, Math.PI * 2);
  spinCtx.strokeStyle = 'rgba(139,148,158,0.35)';
  spinCtx.lineWidth = 1;
  spinCtx.stroke();
  spinCtx.beginPath();
  spinCtx.moveTo(cx, cy - r); spinCtx.lineTo(cx, cy + r);
  spinCtx.moveTo(cx - r, cy); spinCtx.lineTo(cx + r, cy);
  spinCtx.strokeStyle = 'rgba(139,148,158,0.35)';
  spinCtx.stroke();

  spinCtx.beginPath();
  spinCtx.arc(cx + ex * r * 0.75, cy - ey * r * 0.75, 7, 0, Math.PI * 2);
  spinCtx.fillStyle = '#f85149';
  spinCtx.shadowColor = '#f85149';
  spinCtx.shadowBlur = 8;
  spinCtx.fill();
  spinCtx.shadowBlur = 0;

  const mag = Math.hypot(ex, ey);
  let tag = 'Center';
  if (mag > 0.15) {
    const parts = [];
    if (ey > 0.15) parts.push('Top');
    if (ey < -0.15) parts.push('Draw');
    if (ex > 0.15) parts.push('Right');
    if (ex < -0.15) parts.push('Left');
    tag = parts.join(' ') || 'Center';
  }
  document.getElementById('spinText').innerText = tag;
  document.getElementById('spinCoord').innerText =
    `X: ${ex >= 0 ? '+' : ''}${ex.toFixed(2)} | Y: ${ey >= 0 ? '+' : ''}${ey.toFixed(2)}`;
}

function spinFromEvent(ev) {
  const rect = spinCanvas.getBoundingClientRect();
  const px = (ev.clientX - rect.left) / rect.width * spinCanvas.width;
  const py = (ev.clientY - rect.top) / rect.height * spinCanvas.height;
  const cx = spinCanvas.width / 2, cy = spinCanvas.height / 2;
  const r = Math.min(spinCanvas.width, spinCanvas.height) / 2 - 4;
  let ex = (px - cx) / (r * 0.75), ey = -(py - cy) / (r * 0.75);
  const m = Math.hypot(ex, ey);
  if (m > 1) { ex /= m; ey /= m; }
  return [Math.round(ex * 4) / 4, Math.round(ey * 4) / 4];
}

function resetSpin() {
  if (spinWS && spinWS.readyState === 1) {
    spinWS.send(JSON.stringify({op: 'english', x: 0, y: 0}));
  }
}

let draggingSpin = false;
spinCanvas.addEventListener('pointerdown', (e) => {
  draggingSpin = true;
  spinCanvas.setPointerCapture(e.pointerId);
  const [ex, ey] = spinFromEvent(e);
  if (spinWS && spinWS.readyState === 1) {
    spinWS.send(JSON.stringify({op: 'english', x: ex, y: ey}));
  }
});
spinCanvas.addEventListener('pointermove', (e) => {
  if (!draggingSpin) return;
  const [ex, ey] = spinFromEvent(e);
  if (spinWS && spinWS.readyState === 1) {
    spinWS.send(JSON.stringify({op: 'english', x: ex, y: ey}));
  }
});
spinCanvas.addEventListener('pointerup', () => { draggingSpin = false; });


// WebSocket client connection
function connectWS() {
  const badge = document.getElementById('statusBadge');
  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${wsProto}//${location.host}/ws`);
  spinWS = ws;

  ws.onopen = () => {
    badge.innerText = 'Connected (60 Hz)';
    badge.className = 'badge connected';
  };

  ws.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data);
      latestState = data;
      updateUI(data);
    } catch (e) {
      console.error(e);
    }
  };

  ws.onclose = () => {
    badge.innerText = 'Disconnected';
    badge.className = 'badge disconnected';
    setTimeout(connectWS, 1500);
  };
}

connectWS();
requestAnimationFrame(renderFrame);
</script>
</body>
</html>
"""


class WebRadarServer:
    def __init__(self, hud, host="0.0.0.0", port=8080):
        self.hud = hud
        self.host = host
        self.port = port
        self.clients = set()
        self._broadcaster = None
        self.selected_ball = 1
        self.selected_pocket = "TR"
        self.allow_bank = True
        self.app = web.Application()
        self.app.router.add_get("/", self.index)
        self.app.router.add_get("/ws", self.ws_handler)
        # Under uvicorn nothing else starts the push loop, so it is hung off a
        # startup hook.  aiohttp's AppRunner ignores on_startup unless told to,
        # so this stays inert for the live path and start_background keeps
        # owning the loop there.
        self.app.on_startup.append(self._start_broadcaster)

    async def _start_broadcaster(self, app=None):
        if self._broadcaster is None:
            self._broadcaster = asyncio.ensure_future(self.broadcast_loop())

    async def index(self, request):
        return web.Response(text=HTML_PAGE, content_type="text/html")

    async def ws_handler(self, request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        self.clients.add(ws)
        try:
            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                        if data.get("op") == "english":
                            ex = max(-1.0, min(1.0, float(data.get("x", 0.0))))
                            ey = max(-1.0, min(1.0, float(data.get("y", 0.0))))
                            self.hud.nudge_english(d_ex=ex - self.hud.english[0],
                                                   d_ey=ey - self.hud.english[1])
                        elif data.get("op") == "select_target":
                            self.selected_ball = int(data.get("ball", 1))
                            self.selected_pocket = str(data.get("pocket", "TR"))
                            self.allow_bank = bool(data.get("allow_bank", True))
                        elif data.get("op") == "apply_solution":
                            sol_ang = float(data.get("angle", 0.0))
                            sol_pwr = float(data.get("power", 500.0))
                            if hasattr(self.hud, "nudge"):
                                self.hud.nudge(d_angle=sol_ang - self.hud.angle,
                                               d_power=sol_pwr - self.hud.power)
                    except Exception:
                        pass
        finally:
            self.clients.discard(ws)
        return ws

    def get_snapshot(self):
        hud = self.hud
        with hud.lock:
            rack = dict(hud.rack) if hud.rack else {}
            angle = hud.angle
            power = hud.power
            english = hud.english
            engine = dict(hud.engine_state) if hud.engine_state else None
            manual = time.time() < hud.manual_until
            exact_res = dict(hud.exact_result) if hud.exact_result else None
            exact_key = hud.exact_key

        raw_power = engine["power_raw"] if (engine and not manual) else (power - 100.0) / 900.0
        raw_power = max(0.0, min(1.0, float(raw_power)))
        cue_stats = (engine or {}).get("cue_stats") or {}
        k_base = cue_stats.get("k_base")
        speed = raw_to_launch_speed(raw_power, k_base)

        eval_res = evaluate_shot(rack, angle, power, english=english, k_base=k_base)
        verdict = judge_shot(rack, angle, power, [], pulling=(engine.get("pulling") if engine else False))
        sol = solve_pocket(rack, self.selected_ball, self.selected_pocket,
                           k_base=k_base, allow_bank=self.allow_bank)

        key_matches = (exact_key is not None and exact_key == exact_shot_key(angle, power, rack, english=english, k_base=k_base))

        return {
            "rack": {int(k): v for k, v in rack.items()},
            "angle": angle,
            "power": power,
            "raw_power": raw_power,
            "launch_speed": speed,
            "english": [english[0], english[1]],
            "eval": eval_res,
            "verdict": verdict,
            "exact": exact_res if key_matches else None,
            "solved_pocket": sol,
            "selected_ball": self.selected_ball,
            "selected_pocket": self.selected_pocket,
            "allow_bank": self.allow_bank,
            "ts": time.time(),
        }

    @staticmethod
    async def _send(ws, payload):
        """Push one text frame, whichever server's socket this is.

        aiohttp's WebSocketResponse has send_str(); Starlette's WebSocket has
        send_text().  Both are used here (aiohttp for the live HUD, Starlette
        under uvicorn for offline work), and a mismatch shows up as a silent
        stall -- the page loads and no frame ever arrives.
        """
        fn = getattr(ws, "send_str", None) or getattr(ws, "send_text", None)
        if fn is None:
            raise RuntimeError("this socket cannot send text: %r" % (ws,))
        res = fn(payload)
        if asyncio.iscoroutine(res):
            await res

    async def broadcast_loop(self):
        while True:
            if self.clients:
                payload = None
                try:
                    payload = json.dumps(self.get_snapshot())
                except Exception:           # noqa: BLE001 - a bad snapshot is not fatal
                    payload = None
                if payload is not None:
                    await asyncio.gather(
                        *[self._send(ws, payload) for ws in list(self.clients)],
                        return_exceptions=True
                    )
            await asyncio.sleep(0.025)  # 40 Hz stream

    def start_background(self):
        def runner():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            if self._broadcaster is None:
                self._broadcaster = loop.create_task(self.broadcast_loop())
            runner = web.AppRunner(self.app)
            loop.run_until_complete(runner.setup())
            site = web.TCPSite(runner, self.host, self.port)
            loop.run_until_complete(site.start())
            print(f"\n[+] Web Canvas Radar running at: http://{self.host}:{self.port}\n", flush=True)
            loop.run_forever()

        t = threading.Thread(target=runner, daemon=True)
        t.start()
        return t

    def serve_uvicorn(self):
        """Serve on the calling thread with uvicorn (foreground, Ctrl+C stops).

        aiohttp's Application is NOT an ASGI app, so uvicorn cannot serve it --
        it answers 500 for every request.  This builds a small Starlette app
        around the SAME HTML and the same snapshot/broadcast logic, so the front
        end can be driven with no device attached (tools/offline_servo.py).
        """
        try:
            from starlette.applications import Starlette
            from starlette.responses import HTMLResponse
            from starlette.routing import Route, WebSocketRoute
            import uvicorn
        except ImportError as exc:
            raise SystemExit("uvicorn/starlette are needed here: %s" % exc)

        server = self

        async def index(request):
            return HTMLResponse(HTML_PAGE)

        async def ws_endpoint(ws):
            await ws.accept()
            server.clients.add(ws)
            try:
                while True:
                    raw = await ws.receive_text()
                    try:
                        data = json.loads(raw)
                        if data.get("op") == "english":
                            ex = max(-1.0, min(1.0, float(data.get("x", 0.0))))
                            ey = max(-1.0, min(1.0, float(data.get("y", 0.0))))
                            server.hud.nudge_english(
                                d_ex=ex - server.hud.english[0],
                                d_ey=ey - server.hud.english[1])
                        elif data.get("op") == "select_target":
                            server.selected_ball = int(data.get("ball", 1))
                            server.selected_pocket = str(data.get("pocket", "TR"))
                            server.allow_bank = bool(data.get("allow_bank", True))
                        elif data.get("op") == "apply_solution":
                            sol_ang = float(data.get("angle", 0.0))
                            sol_pwr = float(data.get("power", 500.0))
                            if hasattr(server.hud, "nudge"):
                                server.hud.nudge(d_angle=sol_ang - server.hud.angle,
                                                 d_power=sol_pwr - server.hud.power)
                    except Exception:       # noqa: BLE001 - a bad frame is not fatal
                        pass
            except Exception:               # noqa: BLE001 - normal disconnect
                pass
            finally:
                server.clients.discard(ws)

        async def lifespan(_app):
            server._broadcaster = asyncio.ensure_future(server.broadcast_loop())
            yield
            if server._broadcaster:
                server._broadcaster.cancel()

        app = Starlette(routes=[Route("/", index),
                                WebSocketRoute("/ws", ws_endpoint)],
                        lifespan=lifespan)
        uvicorn.run(app, host=self.host, port=self.port, log_level="info")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()

    hud = LiveHUD()
    if not hud.rack:
        print("Error: Could not read table rack from game. Is Eight Ball Pool running on a table?")
        sys.exit(1)

    watcher = RackWatcher(hud)
    watcher.start()

    sampler = EngineSampler(hud)
    sampler.start()

    hud.exact = ExactVerifier(hud)
    hud.exact.start()

    touch = TouchListener(hud.on_touch)
    touch.start()

    server = WebRadarServer(hud, host=args.host, port=args.port)
    server.start_background()

    print(f"Web Dashboard ready. Open http://localhost:{args.port} in your browser.")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping web dashboard...")


if __name__ == "__main__":
    main()
