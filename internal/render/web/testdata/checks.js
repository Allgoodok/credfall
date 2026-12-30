// What the page must do, checked after page.js has run against dom.js.
// CASE names the data it was given. Every failure is printed as a line that
// starts with "FAIL".
(function () {
  var say = typeof print === 'function' ? print : console.log;
  var checks = 0;
  var failures = 0;
  function check(ok, what) {
    checks++;
    if (!ok) {
      failures++;
      say('FAIL: ' + what);
    }
  }
  function same(a, b, what) {
    check(JSON.stringify(a) === JSON.stringify(b), what + ': got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b));
  }

  var $ = document.getElementById;
  var data = DATA;
  function boxes() { return $('nodes').children.filter(function (e) { return e.getAttribute('data-id') !== null; }); }
  function lines() { return $('lines').children; }
  function box(id) { return boxes().filter(function (e) { return e.getAttribute('data-id') === id; })[0]; }
  function line(from, to) { return lines().filter(function (e) { return e.getAttribute('data-id') === from + ' ' + to; })[0]; }
  function withClass(c) {
    return boxes().filter(function (e) { return e.classList.contains(c); }).map(function (e) { return e.getAttribute('data-id'); }).sort();
  }
  function about() { return $('about').textContent; }
  function falls(id) { return data.cuts[id].falls.slice().sort(); }
  function key(e, k) { e.fire('keydown', { key: k }); }

  if (globalThis.pageError) {
    say('FAIL: the page threw: ' + globalThis.pageError);
    return;
  }
  same(fetched, ['data.json'], 'what the page fetched');
  same($('headline').textContent, data.headline, 'the headline');
  same($('subline').textContent, data.subline, 'the line under it');
  same(withClass('fallen'), [], 'faded before any cut');
  same(withClass('cut'), [], 'cut before any cut');
  check(about().indexOf('Click a key to cut it') === 0, 'no hint under the picture at the start: ' + about());
  var button = $('cut');
  check(!button.hidden && button.textContent === 'Cut this', 'the button at the start: ' + button.textContent);
  same(withClass('best'), [data.best], 'the box marked as the best cut');
  check(box(data.best).textContent.indexOf('Cut this first') >= 0, 'the best cut lacks its words');

  function cutIs(id, how) {
    var gone = {};
    falls(id).forEach(function (f) { gone[f] = true; });
    same(withClass('cut'), [id], how + ': the box that is cut');
    same($('subline').textContent, data.cuts[id].says, how + ': the line under the headline');
    check(box(id).getAttribute('aria-pressed') === 'true', how + ': the key is not marked as pressed');
    if (data.cuts[id].advice) {
      check(about().indexOf(data.cuts[id].advice) >= 0, how + ': the advice is not shown: ' + about());
    }
    return gone;
  }
  function restored(how) {
    same(withClass('fallen'), [], how + ': still faded');
    same(withClass('cut'), [], how + ': still cut');
    same(withClass('partly'), [], how + ': still half faded');
    same($('subline').textContent, data.subline, how + ': the line under the headline');
    check(button.textContent === 'Cut this' && button.getAttribute('aria-pressed') === 'false' && button.getAttribute('aria-label').indexOf('Cut this: ') === 0, how + ': the button says ' + button.textContent + ' / ' + button.getAttribute('aria-label'));
  }

  if (CASE === 'demo') {
    same(boxes().length, data.nodes.length, 'boxes drawn');
    same(lines().length, data.lines.length, 'lines drawn');

    // The button cuts the best key: what it protected fades, and says so.
    button.fire('click');
    var gone = cutIs(data.best, 'the button');
    same(withClass('fallen'), falls(data.best), 'the button: what fades');
    check(falls(data.best).length > 0, 'the best cut fades nothing');
    check(button.textContent === 'Restore' && button.getAttribute('aria-pressed') === 'true' && button.getAttribute('aria-label').indexOf('Restore: ') === 0, 'the button after the cut says ' + button.textContent + ' / ' + button.getAttribute('aria-label'));
    falls(data.best).forEach(function (id) {
      check(/Protected by the cut$/.test(box(id).getAttribute('aria-label')), id + ' is faded, and a screen reader is not told: ' + box(id).getAttribute('aria-label'));
    });
    check(/Cut$/.test(box(data.best).getAttribute('aria-label')), 'the cut key is not announced as cut');
    // A line fades when either end is gone: the cut key, or what it
    // protected. The line from the laptop to the cut key fades with it.
    gone[data.best] = true;
    data.lines.forEach(function (l) {
      var should = !!(gone[l.from] || gone[l.to]);
      same(line(l.from, l.to).classList.contains('fallen'), should, 'the line from ' + l.from + ' to ' + l.to + ' faded');
    });

    // A redraw, as after the window changes size, keeps the cut, the
    // advice and the place of the keyboard.
    box(data.best).focus();
    var before = box(data.best);
    window.fire('resize');
    runTimers();
    check(box(data.best) !== before, 'a resize drew nothing again, so this check proves nothing');
    cutIs(data.best, 'after a resize');
    same(withClass('fallen'), falls(data.best), 'after a resize: what fades');
    check(document.activeElement === box(data.best), 'after a resize the keyboard is no longer on the same box');

    // Escape restores. So does the button.
    document.fire('keydown', { key: 'Escape' });
    restored('Escape');
    button.fire('click');
    button.fire('click');
    restored('the button, pressed twice');

    // Any other key can be cut with the keyboard, and restored.
    var others = Object.keys(data.cuts).filter(function (id) { return id !== data.best && data.cuts[id].falls.length > 0; });
    check(others.length > 0, 'the data has no second key that protects something');
    others.forEach(function (id) {
      key(box(id), 'Enter');
      cutIs(id, 'Enter on ' + id);
      same(withClass('fallen'), falls(id), 'Enter on ' + id + ': what fades');
      check(button.textContent === 'Cut this', 'the button reads Restore while another key is cut');
      key(box(id), ' ');
      restored('Space on ' + id);
      // A click does the same, and a click on another key moves the cut.
      box(id).fire('click');
      same(withClass('fallen'), falls(id), 'a click on ' + id + ': what fades');
      box(data.best).fire('click');
      same(withClass('fallen'), falls(data.best), 'a click on the best key while ' + id + ' is cut: what fades');
      box(data.best).fire('click');
      restored('a second click on the best key');
    });
    // Other keys do nothing.
    key(box(data.best), 'a');
    restored('the letter a');

    // A line says how it is known.
    var l = data.lines[data.lines.length - 1];
    line(l.from, l.to).fire('click');
    same(about(), l.about.join(''), 'a click on a line');
    check(line(l.from, l.to).classList.contains('chosen'), 'the chosen line is not marked');
    // A box that is no key says what it is, and cuts nothing.
    var plain = data.nodes.filter(function (n) { return n.type !== 'credential' && n.type !== 'machine'; })[0];
    box(plain.id).fire('click');
    same(about(), plain.about.join(''), 'a click on a box that is no key');
    restored('a click on a box that is no key');
  }

  if (CASE === 'groups') {
    var groups = Object.keys(data.groups);
    same(groups.length, 3, 'groups in the data');
    var folded = data.nodes.filter(function (n) { return n.group; }).length;
    same(boxes().length, data.nodes.length - folded + groups.length, 'boxes drawn while the groups are closed');
    function groupOf(label, unreached) {
      return groups.filter(function (g) { return data.groups[g].label === label && !!data.groups[g].unreached === unreached; })[0];
    }
    var many = groupOf('45 servers', false), few = groupOf('3 servers', false), far = groupOf('3 servers', true);
    check(many && few && far, 'the three groups: ' + JSON.stringify(data.groups));
    check(/Click to list them$/.test(box(many).getAttribute('aria-label')), 'a closed group does not say how to open it: ' + box(many).getAttribute('aria-label'));
    check(box(far).classList.contains('unreached') && /Not counted/.test(box(far).textContent) && box(far).getAttribute('aria-label') === '3 servers. Not counted', 'the group of servers that are not counted does not say so, or says it twice: ' + box(far).getAttribute('aria-label'));

    // One line into a closed group, drawn as the least sure of those it
    // stands for: one server is named in a settings file, the rest are
    // guesses.
    var toMany = line('k1', many);
    check(toMany && lines().filter(function (e) { return e.getAttribute('data-id') === 'k1 ' + many; }).length === 1, 'not exactly one line from the key to its group');
    var stroke = toMany.children[1].getAttribute('class');
    check(/dotted/.test(stroke) && !/dashed|solid/.test(stroke), 'the line to the group is drawn as "' + stroke + '", want dotted');

    // The best cut protects 44 of the 45: the box says so, and is not
    // drawn as if nothing had happened, nor as if all had gone.
    same(data.best, 'k1', 'the best cut');
    button.fire('click');
    cutIs('k1', 'the button');
    check(box(many).classList.contains('partly') && !box(many).classList.contains('fallen'), 'the group is drawn as ' + box(many).getAttribute('class'));
    check(/44 of 45 protected by the cut/.test(box(many).textContent), 'the group says: ' + box(many).textContent);
    check(/44 of 45 protected by the cut$/.test(box(many).getAttribute('aria-label')), 'the group is announced as: ' + box(many).getAttribute('aria-label'));
    check(!line('k2', many).classList.contains('fallen'), 'the other key\'s line to the group faded');

    // Opening the group while the key is cut keeps the cut and the
    // advice, and leaves the keyboard on the first server.
    box(many).focus();
    key(box(many), 'Enter');
    same(boxes().length, data.nodes.length - folded + groups.length - 1 + 45, 'boxes drawn after one group is opened');
    cutIs('k1', 'after opening a group');
    same(withClass('fallen'), falls('k1'), 'after opening a group: what fades');
    same(falls('k1').length, 44, 'what the best cut fades');
    var first = data.nodes.filter(function (n) { return n.group === many; })[0].id;
    check(document.activeElement === box(first), 'after opening a group the keyboard is not on its first server');
    document.fire('keydown', { key: 'Escape' });
    restored('Escape');

    // A group whose servers all fall fades whole. The servers that are not
    // counted stay as they are.
    box('k3').fire('click');
    cutIs('k3', 'a click on the third key');
    check(box(few).classList.contains('fallen') && /All protected by the cut/.test(box(few).textContent), 'the small group: ' + box(few).getAttribute('class') + ' ' + box(few).textContent);
    check(!box(far).classList.contains('fallen') && !box(far).classList.contains('partly') && /Not counted/.test(box(far).textContent), 'the group that is not counted: ' + box(far).getAttribute('class'));
    box('k3').fire('click');
    restored('a second click on the third key');
    check(/Click to list them/.test(box(few).textContent), 'the small group after the restore: ' + box(few).textContent);
  }

  say(failures ? 'failed ' + failures + ' of ' + checks : 'ok ' + checks);
})();
