// A stand-in for the parts of a browser that page.js uses, so that a test
// can run the script in a plain JavaScript engine and press its buttons.
// It lays nothing out: every text is as wide as its letters times seven.
(function () {
  function El(name) {
    this.name = name;
    this.attrs = {};
    this.children = [];
    this.listeners = {};
    this.style = {};
    this.text = '';
    this.hidden = false;
    var self = this;
    this.classList = {
      list: function () { return (self.attrs['class'] || '').split(' ').filter(Boolean); },
      contains: function (c) { return this.list().indexOf(c) >= 0; },
      add: function (c) { if (!this.contains(c)) { self.attrs['class'] = this.list().concat([c]).join(' '); } },
      remove: function (c) { self.attrs['class'] = this.list().filter(function (x) { return x !== c; }).join(' '); },
      toggle: function (c, on) { if (on) { this.add(c); } else { this.remove(c); } }
    };
  }
  El.prototype.setAttribute = function (k, v) { this.attrs[k] = String(v); };
  El.prototype.getAttribute = function (k) { return k in this.attrs ? this.attrs[k] : null; };
  El.prototype.appendChild = function (c) { c.parent = this; this.children.push(c); return c; };
  El.prototype.removeChild = function (c) {
    this.children = this.children.filter(function (x) { return x !== c; });
    c.parent = null;
    if (document.activeElement === c) { document.activeElement = document.body; }
    return c;
  };
  El.prototype.addEventListener = function (type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); };
  El.prototype.fire = function (type, ev) {
    ev = ev || {};
    ev.preventDefault = ev.preventDefault || function () {};
    (this.listeners[type] || []).slice().forEach(function (fn) { fn(ev); });
  };
  El.prototype.focus = function () { document.activeElement = this; };
  El.prototype.getComputedTextLength = function () { return this.text.length * 7; };
  El.prototype.getBoundingClientRect = function () { return { top: 90, left: 0, width: 1180, height: 400 }; };
  Object.defineProperty(El.prototype, 'firstChild', { get: function () { return this.children[0] || null; } });
  Object.defineProperty(El.prototype, 'textContent', {
    get: function () { return this.text + this.children.map(function (c) { return c.textContent; }).join(''); },
    set: function (v) { this.children = []; this.text = String(v); }
  });
  Object.defineProperty(El.prototype, 'className', {
    get: function () { return this.attrs['class'] || ''; },
    set: function (v) { this.attrs['class'] = String(v); }
  });
  El.prototype.clientWidth = 1180;
  El.prototype.offsetHeight = 120;

  var byId = {};
  ['nodes', 'lines', 'stack', 'below', 'about', 'subline', 'cut', 'headline', 'banner', 'footer', 'team', 'notes'].forEach(function (id) {
    byId[id] = new El(id);
  });
  byId.cut.hidden = true;
  byId.cut.text = 'Cut this';
  byId.banner.hidden = true;
  byId.team.hidden = true;

  var body = new El('body');
  var docListeners = {};
  globalThis.document = {
    body: body,
    activeElement: body,
    getElementById: function (id) {
      if (!byId[id]) { throw new Error('the page has no element ' + id); }
      return byId[id];
    },
    createElementNS: function (ns, name) { return new El(name); },
    createElement: function (name) { return new El(name); },
    addEventListener: function (type, fn) { (docListeners[type] = docListeners[type] || []).push(fn); },
    fire: function (type, ev) { (docListeners[type] || []).forEach(function (fn) { fn(ev || {}); }); }
  };

  var winListeners = {};
  globalThis.window = {
    innerHeight: 630,
    scrollY: 0,
    addEventListener: function (type, fn) { (winListeners[type] = winListeners[type] || []).push(fn); },
    fire: function (type) { (winListeners[type] || []).forEach(function (fn) { fn({}); }); }
  };

  // Timers run when the test says so.
  var timers = [];
  globalThis.setTimeout = function (fn) { timers.push(fn); return timers.length; };
  globalThis.clearTimeout = function (n) { if (n) { timers[n - 1] = null; } };
  globalThis.runTimers = function () {
    var due = timers;
    timers = [];
    due.forEach(function (fn) { if (fn) { fn(); } });
  };

  // fetch answers at once, with the data the test gives.
  function settled(value, failed) {
    return {
      then: function (fn) {
        if (failed) { return this; }
        try { return settled(fn(value), false); } catch (e) { globalThis.pageError = e; return settled(e, true); }
      },
      catch: function (fn) { return failed ? settled(fn(value), false) : this; }
    };
  }
  globalThis.fetched = [];
  globalThis.fetch = function (address) {
    globalThis.fetched.push(address);
    return settled({ ok: true, json: function () { return globalThis.DATA; } }, false);
  };
})();
