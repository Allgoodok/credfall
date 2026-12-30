// The picture. Everything it shows comes from data.json, which the Go side
// builds: what is drawn, what each cut fades and every sentence. This file
// does the layout and the clicks.
//
// Every string goes on the page with textContent. Nothing here builds markup
// from a string.
'use strict';
(function () {
  var SVG = 'http://www.w3.org/2000/svg';
  var HINT = 'Click a key to cut it. Click a line to see how it is known.';

  var nodesSvg = document.getElementById('nodes');
  var linesSvg = document.getElementById('lines');
  var stack = document.getElementById('stack');
  var below = document.getElementById('below');
  var aboutBox = document.getElementById('about');
  var subline = document.getElementById('subline');
  var button = document.getElementById('cut');

  var data = null;
  var byId = {};      // node by id, group boxes included
  var kids = {};      // the nodes drawn under each node
  var open = {};      // groups that were opened
  var cutId = null;   // the credential that is cut, if any
  var shown = [];     // the nodes that are drawn, with their place
  var drawn = [];     // the lines that are drawn
  var standsFor = {}; // for a node folded into a group: the group's id
  var chosen = null;  // the element whose details are shown
  var colGap = 46;    // the room between two columns
  var rowHeight = 46; // the height of a row
  var topPad = 16;    // room above the first row, for "Cut this first"
  var RANK = { dotted: 0, dashed: 1, solid: 2 };

  function svgEl(name, attrs, text) {
    var e = document.createElementNS(SVG, name);
    for (var k in attrs) {
      e.setAttribute(k, attrs[k]);
    }
    if (text !== undefined) {
      e.textContent = text;
    }
    return e;
  }

  function setText(id, text) {
    document.getElementById(id).textContent = text;
  }

  function clear(e) {
    while (e.firstChild) {
      e.removeChild(e.firstChild);
    }
  }

  // ---- what is drawn ----

  function groupBox(id) {
    if (!byId[id]) {
      var g = data.groups[id];
      byId[id] = {
        id: id, type: 'group', label: g.label, members: [], unreached: !!g.unreached,
        about: [g.label + (g.unreached ? ', not counted' : '') + '. Click to list them.']
      };
    }
    return byId[id];
  }

  // The nodes drawn under a node. A closed group is one box.
  function children(id) {
    var out = [];
    var seen = {};
    (kids[id] || []).forEach(function (n) {
      if (n.group && !open[n.group]) {
        var box = groupBox(n.group);
        if (!seen[n.group]) {
          seen[n.group] = true;
          box.members = [];
          box.column = n.column;
          out.push(box);
        }
        box.members.push(n);
      } else {
        out.push(n);
      }
    });
    return out;
  }

  function fold(n, into) {
    standsFor[n.id] = into;
    (kids[n.id] || []).forEach(function (k) { fold(k, into); });
  }

  // Each node with nothing under it gets a row of its own. A node with
  // things under it stands level with their middle.
  function place() {
    shown = [];
    standsFor = {};
    var rows = 0;
    function put(n) {
      shown.push(n);
      if (n.type === 'group') {
        n.members.forEach(function (m) { fold(m, n.id); });
        n.row = rows++;
        return;
      }
      var c = children(n.id);
      if (!c.length) {
        n.row = rows++;
        return;
      }
      c.forEach(put);
      n.row = (c[0].row + c[c.length - 1].row) / 2;
    }
    data.nodes.forEach(function (n) {
      if (!n.parent) {
        put(n);
      }
    });
    return rows;
  }

  // ---- text that fits ----

  var ruler = null;
  var widths = new Map(); // not a plain object: a label may be "constructor"
  function width(text) {
    if (!widths.has(text)) {
      ruler.textContent = text;
      widths.set(text, ruler.getComputedTextLength());
    }
    return widths.get(text);
  }

  // Break a label into at most two lines that fit, ending in "…" when it
  // is longer than that.
  function fit(label, room, bold) {
    var factor = bold ? 1.06 : 1;
    var fits = function (s) { return width(s) * factor <= room; };
    if (fits(label)) {
      return [label];
    }
    var words = label.split(' ');
    var first = '';
    var i = 0;
    while (i < words.length && fits(first ? first + ' ' + words[i] : words[i])) {
      first = first ? first + ' ' + words[i] : words[i];
      i++;
    }
    var rest;
    if (!first) {
      // One long word: break it where the room ends.
      var cut = label.length;
      while (cut > 1 && !fits(label.slice(0, cut))) {
        cut--;
      }
      first = label.slice(0, cut);
      rest = label.slice(cut);
    } else {
      rest = words.slice(i).join(' ');
    }
    if (!fits(rest)) {
      while (rest.length > 1 && !fits(rest + '…')) {
        rest = rest.slice(0, -1);
      }
      rest += '…';
    }
    return [first, rest];
  }

  // ---- drawing ----

  // The id of the box or line that has the keyboard, to give it back after
  // a redraw makes new elements.
  function focused() {
    var el = document.activeElement;
    var id = null;
    shown.forEach(function (n) { if (n.el === el) { id = n.id; } });
    drawn.forEach(function (l) { if (l.el === el) { id = l.id; } });
    return id;
  }

  function focusOn(id) {
    var el = null;
    shown.forEach(function (n) { if (n.id === id) { el = n.el; } });
    drawn.forEach(function (l) { if (l.id === id) { el = l.el; } });
    if (el) {
      el.focus();
    }
  }

  function draw(focusId) {
    if (focusId === undefined) {
      focusId = focused();
    }
    var rows = place();
    clear(nodesSvg);
    clear(linesSvg);
    ruler = svgEl('text', { x: -1000, y: -1000, 'aria-hidden': 'true' });
    var rulerGroup = svgEl('g', { class: 'node' });
    rulerGroup.appendChild(ruler);
    nodesSvg.appendChild(rulerGroup);

    // Columns: the laptop, then one for each step that is shown, then the
    // unknowns.
    var deepest = 1;
    shown.forEach(function (n) {
      if (n.type !== 'unknown' && n.column > deepest) {
        deepest = n.column;
      }
    });
    var cols = deepest + 2;
    var mid = cols - 2;
    var pad = 14, laptop = 96, dot = 34;
    var room = Math.max(stack.clientWidth - 20, 940);
    var gap = colGap;
    var box = Math.floor((room - 2 * pad - laptop - dot - gap * (cols - 1)) / mid);
    box = Math.max(150, Math.min(300, box));
    var total = 2 * pad + laptop + dot + gap * (cols - 1) + box * mid;
    var left = function (col) {
      if (col <= 0) {
        return pad;
      }
      if (col >= cols - 1) {
        return pad + laptop + gap + mid * (box + gap);
      }
      return pad + laptop + gap + (col - 1) * (box + gap);
    };

    // Rows: as tall as the window allows, within limits.
    var top = stack.getBoundingClientRect().top + window.scrollY;
    var free = window.innerHeight - top - below.offsetHeight - 6 - topPad;
    var rowH = Math.max(46, Math.min(70, Math.floor(free / Math.max(rows, 1))));
    var height = topPad + Math.max(rows, 1) * rowH;
    rowHeight = rowH;

    [nodesSvg, linesSvg].forEach(function (s) {
      s.setAttribute('width', total);
      s.setAttribute('height', height);
      s.setAttribute('viewBox', '0 0 ' + total + ' ' + height);
    });

    shown.forEach(function (n) {
      n.y = topPad + rowH * (n.row + 0.5);
      n.x = left(n.column);
      if (n.type === 'unknown') {
        n.w = dot;
        n.h = dot;
      } else if (n.type === 'group') {
        // Two lines: what it holds, and its state, which a cut changes.
        n.w = box;
        n.lines = [fit(n.label, n.w - 18, false)[0], ''];
        n.h = 42;
      } else {
        n.w = n.type === 'machine' ? laptop : box;
        n.lines = fit(n.label, n.w - 18, n.type === 'credential' || n.type === 'machine');
        n.h = n.lines.length > 1 ? 42 : 30;
      }
      drawNode(n);
    });

    // Lines between what is drawn. The lines into a closed group are drawn
    // as one, to the group's box, and as the least sure of them: one guess
    // among them makes the whole line a guess.
    drawn = [];
    var folds = new Map();
    var order = [];
    data.lines.forEach(function (l) {
      var from = byId[standsFor[l.from] || l.from];
      var to = byId[standsFor[l.to] || l.to];
      if (!from || !to || from === to || from.y === undefined || to.y === undefined) {
        return;
      }
      if (to.type !== 'group' && from.type !== 'group') {
        order.push({ line: l, from: from, to: to, folded: false });
        return;
      }
      var key = from.id + ' ' + to.id;
      var f = folds.get(key);
      if (!f) {
        f = { line: { from: from.id, to: to.id, style: l.style, thick: !!l.thick }, from: from, to: to, folded: true };
        folds.set(key, f);
        order.push(f);
        return;
      }
      if (RANK[l.style] < RANK[f.line.style]) {
        f.line.style = l.style;
      }
      f.line.thick = f.line.thick && !!l.thick;
    });
    order.forEach(function (o) { drawLine(o.line, o.from, o.to, o.folded); });

    applyCut(false);
    restoreChosen();
    if (focusId) {
      focusOn(focusId);
    }
  }

  function activate(e, fn) {
    e.addEventListener('click', fn);
    e.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        fn();
      }
    });
  }

  function drawNode(n) {
    var cls = 'node ' + n.type;
    if (n.id === data.best) {
      cls += ' best';
    }
    if (n.unreached) {
      cls += ' unreached';
    }
    var g = svgEl('g', { class: cls, tabindex: '0', role: 'button', 'data-id': n.id });
    if (n.type === 'unknown') {
      g.appendChild(svgEl('circle', { class: 'shape', cx: n.x + n.w / 2, cy: n.y, r: n.w / 2 - 1 }));
      g.appendChild(svgEl('text', { x: n.x + n.w / 2, y: n.y + 5.5, 'text-anchor': 'middle' }, '?'));
    } else {
      g.appendChild(svgEl('rect', { class: 'shape', x: n.x, y: n.y - n.h / 2, width: n.w, height: n.h, rx: 7 }));
      var first = n.y + 4.5 - (n.lines.length - 1) * 8;
      n.lines.forEach(function (text, i) {
        var t = svgEl('text', { x: n.x + 9, y: first + i * 16 }, text);
        if (n.type === 'group' && i === 1) {
          t.setAttribute('class', 'state');
          n.stateEl = t;
        }
        g.appendChild(t);
      });
      if (n.id === data.best) {
        g.appendChild(svgEl('text', { class: 'tag', x: n.x + 2, y: n.y - n.h / 2 - 6 }, 'Cut this first'));
      }
    }
    n.el = g;
    n.says = n.about || [n.label];
    activate(g, function () {
      if (n.type === 'group') {
        // Open it, and leave the keyboard on the first thing it held.
        open[n.id] = true;
        if (chosen === n) {
          chosen = null;
        }
        draw(n.members.length ? n.members[0].id : null);
        return;
      }
      choose(n);
      if (n.type === 'credential' && data.cuts[n.id]) {
        setCut(cutId === n.id ? null : n.id);
      }
    });
    nodesSvg.appendChild(g);
    label(n);
  }

  // What a screen reader says for a node: its name, and its state.
  function label(n) {
    var text = n.type === 'unknown' ? 'Unknown: ' + n.label : n.label;
    if (n.id === data.best) {
      text += '. Cut this first';
    }
    if (n.unreached && n.type !== 'group') {
      text += '. Not counted';
    }
    if (n.type === 'group') {
      text += '. ' + (n.state || 'Click to list them');
    } else if (n.el.classList.contains('cut')) {
      text += '. Cut';
    } else if (n.el.classList.contains('fallen')) {
      text += '. Protected by the cut';
    }
    n.el.setAttribute('aria-label', text);
    if (n.type === 'credential') {
      n.el.setAttribute('aria-pressed', cutId === n.id ? 'true' : 'false');
    }
  }

  // The level a line runs along between its two ends: the row of its end
  // if no box is in the way there, or else just above or below that row.
  // A line to what hangs under its start never has a box in the way.
  function level(from, to, half) {
    var x1 = from.x + from.w + half, x2 = to.x - half;
    var free = function (y) {
      return !shown.some(function (n) {
        return n !== from && n !== to && n.x < x2 && n.x + n.w > x1 && Math.abs(n.y - y) < n.h / 2 + 3;
      });
    };
    var tries = [to.y, to.y - rowHeight / 2, to.y + rowHeight / 2];
    for (var i = 0; i < tries.length; i++) {
      if (free(tries[i])) {
        return tries[i];
      }
    }
    return to.y;
  }

  // A path through some points, with each corner rounded.
  function corners(points) {
    var pts = points.filter(function (p, i) {
      return i === 0 || p[0] !== points[i - 1][0] || p[1] !== points[i - 1][1];
    });
    var d = 'M' + pts[0][0] + ' ' + pts[0][1];
    for (var i = 1; i < pts.length - 1; i++) {
      var a = pts[i - 1], b = pts[i], c = pts[i + 1];
      var r = Math.min(9, Math.hypot(b[0] - a[0], b[1] - a[1]) / 2, Math.hypot(c[0] - b[0], c[1] - b[1]) / 2);
      var toward = function (p, q) {
        var len = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1;
        return [p[0] + (q[0] - p[0]) * r / len, p[1] + (q[1] - p[1]) * r / len];
      };
      var in1 = toward(b, a), out1 = toward(b, c);
      d += ' L' + in1[0] + ' ' + in1[1] + ' Q' + b[0] + ' ' + b[1] + ' ' + out1[0] + ' ' + out1[1];
    }
    var end = pts[pts.length - 1];
    return d + ' L' + end[0] + ' ' + end[1];
  }

  function drawLine(l, from, to, folded) {
    var x1 = from.x + from.w, y1 = from.y, x2 = to.x, y2 = to.y;
    var d;
    if (x2 > x1) {
      // Out of the start, along one level, into the end. Lines from one
      // node share the upright part, so a node with many things under it
      // gets one trunk and not a tangle.
      var half = Math.min(colGap, x2 - x1) / 2;
      d = corners([[x1, y1], [x1 + half, y1], [x1 + half, level(from, to, half)], [x2 - half, level(from, to, half)], [x2 - half, y2], [x2, y2]]);
    } else {
      // A link back to something further left loops round.
      d = 'M' + x1 + ' ' + y1 + ' C' + (x1 + 40) + ' ' + y1 + ' ' + (x2 - 40) + ' ' + y2 + ' ' + x2 + ' ' + y2;
    }
    var says = folded ? [(to.type === 'group' ? to : from).label + '. Click the box to list them.'] : l.about;
    var g = svgEl('g', { class: 'line', tabindex: '0', role: 'button', 'aria-label': says.join(' '), 'data-id': l.from + ' ' + l.to });
    g.appendChild(svgEl('path', { class: 'hit', d: d }));
    g.appendChild(svgEl('path', { class: 'stroke ' + l.style + (l.thick ? ' thick' : ''), d: d }));
    var line = { el: g, says: says, from: from, to: to, needs: folded ? [] : (l.needs || []), id: l.from + ' ' + l.to };
    activate(g, function () { choose(line); });
    linesSvg.appendChild(g);
    drawn.push(line);
  }

  // ---- details ----

  function say(lines, hint) {
    clear(aboutBox);
    lines.forEach(function (text) {
      var p = document.createElement('p');
      p.textContent = text;
      if (hint) {
        p.className = 'hint';
      }
      aboutBox.appendChild(p);
    });
  }

  // What the box under the picture says: the chosen box or line, or else
  // the key that is cut, or else a hint. A key comes with its advice.
  function tell() {
    var thing = chosen;
    if (!thing && cutId && byId[cutId]) {
      thing = { id: cutId, says: byId[cutId].about };
    }
    if (!thing) {
      say([HINT], true);
      return;
    }
    var lines = thing.says.slice();
    var c = data.cuts[thing.id];
    if (c && c.advice) {
      lines.push(c.advice);
    }
    say(lines, false);
  }

  function choose(thing) {
    if (chosen && chosen.el) {
      chosen.el.classList.remove('chosen');
    }
    chosen = thing || null;
    if (chosen) {
      chosen.el.classList.add('chosen');
    }
    tell();
  }

  // After a redraw the elements are new: find the chosen thing again.
  function restoreChosen() {
    var was = chosen;
    chosen = null;
    var again = null;
    if (was) {
      shown.forEach(function (n) { if (n.id === was.id) { again = n; } });
      drawn.forEach(function (l) { if (l.id === was.id) { again = l; } });
    }
    choose(again);
  }

  // ---- the cut ----

  function setCut(id) {
    cutId = id;
    applyCut(true);
    tell();
  }

  function applyCut(animate) {
    var gone = {};
    if (cutId) {
      gone[cutId] = true;
      data.cuts[cutId].falls.forEach(function (id) { gone[id] = true; });
    }
    // How many of a closed group's members the cut protects.
    var lost = function (n) {
      return n.members.filter(function (m) { return gone[m.id]; }).length;
    };
    var fell = function (n) {
      if (n.type === 'group') {
        return n.members.length > 0 && lost(n) === n.members.length;
      }
      return !!gone[n.id];
    };
    shown.forEach(function (n) {
      // Things further right fade a little later, so the cut is seen to
      // travel along the chain.
      n.el.style.transitionDelay = animate && cutId ? (n.column * 110) + 'ms' : '0ms';
      n.el.classList.toggle('fallen', fell(n) && n.id !== cutId);
      n.el.classList.toggle('cut', n.id === cutId);
      if (n.type === 'group') {
        // A closed group says in words how much of it the cut protects,
        // and is half faded when that is only a part.
        var k = lost(n);
        n.state = n.unreached ? 'Not counted' : '';
        if (k > 0 && k < n.members.length) {
          n.state = k + ' of ' + n.members.length + ' protected by the cut';
        } else if (k > 0) {
          n.state = 'All protected by the cut';
        }
        n.el.classList.toggle('partly', k > 0 && k < n.members.length);
        n.stateEl.textContent = n.state || 'Click to list them';
      }
      label(n);
    });
    drawn.forEach(function (l) {
      var falls = fell(l.from) || fell(l.to) || l.needs.some(function (id) { return gone[id]; });
      l.el.style.transitionDelay = animate && cutId ? (l.to.column * 110 - 60) + 'ms' : '0ms';
      l.el.classList.toggle('fallen', falls);
    });

    subline.textContent = cutId ? data.cuts[cutId].says : data.subline;
    subline.classList.toggle('cut', !!cutId);
    if (data.best) {
      var on = cutId === data.best;
      button.textContent = on ? 'Restore' : 'Cut this';
      button.setAttribute('aria-label', (on ? 'Restore: ' : 'Cut this: ') + byId[data.best].label);
      button.setAttribute('aria-pressed', on ? 'true' : 'false');
    }
  }

  // ---- start ----

  function start(d) {
    data = d;
    setText('headline', d.headline);
    if (d.banner) {
      var banner = document.getElementById('banner');
      banner.textContent = d.banner;
      banner.hidden = false;
    }
    setText('footer', d.footer);
    if (d.team) {
      var team = document.getElementById('team');
      team.href = d.team;
      team.hidden = false;
    }
    var notes = document.getElementById('notes');
    d.notes.forEach(function (text) {
      var li = document.createElement('li');
      li.textContent = text;
      notes.appendChild(li);
    });

    d.nodes.forEach(function (n) {
      byId[n.id] = n;
      if (n.parent) {
        (kids[n.parent] = kids[n.parent] || []).push(n);
      }
    });

    if (d.best) {
      button.hidden = false;
      button.addEventListener('click', function () {
        if (cutId !== d.best) {
          choose(byId[d.best].el ? byId[d.best] : null);
        }
        setCut(cutId === d.best ? null : d.best);
      });
    }
    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && cutId) {
        setCut(null);
      }
    });

    draw();
    var timer = null;
    window.addEventListener('resize', function () {
      clearTimeout(timer);
      timer = setTimeout(function () { draw(); }, 120);
    });
  }

  fetch('data.json', { credentials: 'same-origin', cache: 'no-store' })
    .then(function (r) {
      if (!r.ok) {
        throw new Error('no data');
      }
      return r.json();
    })
    .then(start)
    .catch(function () {
      setText('headline', 'The picture could not be loaded.');
      subline.textContent = 'Run the command again.';
    });
})();
