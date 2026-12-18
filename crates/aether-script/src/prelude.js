// aether-script prelude (ADR-0023, plan M4.15 §2.4).
//
// Evaluated once per run in a fresh context, before the user script. It is a
// function expression: Rust calls it with the native bridge `B` and the run's
// input, and keeps the returned control object. Nothing here is reachable from
// the user script except the app globals it installs, so a script cannot call
// the bridge directly or replace what the prelude captured (JSON, Promise...).
//
// Identity (Q39 (a)): a script sees the globals of the app it came from.
//   surge: $httpClient, $persistentStore, $notification, $environment, $script, $utils
//   loon:  $httpClient, $persistentStore, $notification, $loon, $script, $utils
//   qx:    $task, $prefs, $notify
// All of them: $request / $response (by kind), $done, $argument (when given),
// console, setTimeout / clearTimeout.
(function (B, input) {
  'use strict';
  const G = globalThis;
  const stringify = JSON.stringify;
  const parse = JSON.parse;
  const defineProperty = Object.defineProperty;
  const keysOf = Object.keys;
  const hasOwn = Function.prototype.call.bind(Object.prototype.hasOwnProperty);
  const isArray = Array.isArray;
  const PromiseC = Promise;
  const U8 = Uint8Array;
  const AB = ArrayBuffer;
  const isView = ArrayBuffer.isView;
  const StringC = String;
  const MapC = Map;

  const flavor = input.flavor; // 'surge' | 'loon' | 'qx'
  const kind = input.kind; // 'request' | 'response' | 'cron'
  const binary = input.binary === true;

  const timers = new MapC();
  const pending = new MapC();

  function setData(obj, key, value) {
    defineProperty(obj, key, { value: value, writable: true, enumerable: true, configurable: true });
  }

  // A property computed on first read (bodies are copied into the JS heap only
  // when a script looks at them); writing replaces it with a plain value.
  function lazy(obj, key, make) {
    defineProperty(obj, key, {
      enumerable: true,
      configurable: true,
      get() {
        const v = make();
        setData(obj, key, v);
        return v;
      },
      set(v) {
        setData(obj, key, v);
      },
    });
  }

  function headerObject(list) {
    const o = {};
    for (let i = 0; i < list.length; i++) {
      const k = list[i][0];
      const v = list[i][1];
      setData(o, k, hasOwn(o, k) ? o[k] + ', ' + v : v);
    }
    return o;
  }

  function headerList(h) {
    if (h === undefined || h === null || typeof h !== 'object') return undefined;
    const out = [];
    const ks = keysOf(h);
    for (let i = 0; i < ks.length; i++) {
      const v = h[ks[i]];
      if (v === undefined || v === null) continue;
      if (isArray(v)) {
        for (let j = 0; j < v.length; j++) out.push([ks[i], StringC(v[j])]);
      } else {
        out.push([ks[i], StringC(v)]);
      }
    }
    return out;
  }

  // -> string | Uint8Array | undefined
  function bodyValue(v) {
    if (v === undefined || v === null) return undefined;
    if (typeof v === 'string') return v;
    if (v instanceof U8) return v;
    if (v instanceof AB) return new U8(v);
    if (isView(v)) return new U8(v.buffer, v.byteOffset, v.byteLength);
    if (typeof v === 'object') return stringify(v);
    return StringC(v);
  }

  function bytesValue(v) {
    if (v instanceof U8) return v;
    if (v instanceof AB) return new U8(v);
    if (isView(v)) return new U8(v.buffer, v.byteOffset, v.byteLength);
    return undefined;
  }

  function parseStatus(s) {
    if (typeof s === 'number' && s >= 100 && s <= 999) return s | 0;
    const m = /(\d{3})/.exec(StringC(s));
    return m ? parseInt(m[1], 10) : 200;
  }

  const REASONS = {
    200: 'OK', 201: 'Created', 204: 'No Content', 206: 'Partial Content',
    301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified', 307: 'Temporary Redirect',
    308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden',
    404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable',
  };
  function statusLine(code) {
    const r = REASONS[code];
    return 'HTTP/1.1 ' + code + (r ? ' ' + r : '');
  }

  function text(v) {
    return v === undefined || v === null ? '' : StringC(v);
  }

  // ---- $request / $response ------------------------------------------------
  function addBody(obj, which, has) {
    if (!has) return;
    if (flavor === 'qx') {
      lazy(obj, 'body', () => B.text(which));
      lazy(obj, 'bodyBytes', () => B.bytes(which).buffer);
    } else {
      lazy(obj, 'body', () => (binary ? B.bytes(which) : B.text(which)));
    }
  }

  if (input.request) {
    const r = input.request;
    const req = { url: r.url, method: r.method, headers: headerObject(r.headers) };
    addBody(req, 0, r.hasBody);
    G.$request = req;
  }
  if (input.response) {
    const r = input.response;
    const resp = { headers: headerObject(r.headers) };
    if (flavor === 'qx') {
      resp.statusCode = r.status;
      resp.status = statusLine(r.status);
    } else {
      resp.status = r.status;
    }
    addBody(resp, 1, r.hasBody);
    G.$response = resp;
  }

  // ---- $done ----------------------------------------------------------------
  // Every app's shape is accepted whatever the script's identity:
  //   {response: {...}}            Surge / Loon synthetic response (request scripts)
  //   {status, headers, body}      QX echo response (request scripts)
  //   {url, method, headers, body} request change
  //   {status, headers, body}      response change (response scripts)
  //   bodyBytes                    QX binary body, preferred over body
  let finished = false;
  function respondOf(r) {
    const out = { k: 'respond', status: parseStatus(r.status !== undefined ? r.status : r.statusCode), headers: headerList(r.headers) || [] };
    return [out, bodyValue(r.bodyBytes !== undefined ? r.bodyBytes : r.body)];
  }
  function done(arg) {
    if (finished) return;
    finished = true;
    const o = arg !== null && typeof arg === 'object' ? arg : {};
    let out;
    let body;
    if (kind === 'cron') {
      out = { k: 'pass' };
    } else if (o.response !== null && typeof o.response === 'object') {
      [out, body] = respondOf(o.response);
    } else if (kind === 'request' && o.status !== undefined && o.status !== null) {
      [out, body] = respondOf(o);
    } else {
      out = { k: kind };
      let changed = false;
      if (kind === 'request') {
        if (o.url !== undefined && o.url !== null) { out.url = StringC(o.url); changed = true; }
        if (o.method !== undefined && o.method !== null) { out.method = StringC(o.method); changed = true; }
      } else if (o.status !== undefined && o.status !== null) {
        out.status = parseStatus(o.status);
        changed = true;
      }
      const h = headerList(o.headers);
      if (h) { out.headers = h; changed = true; }
      body = bodyValue(o.bodyBytes !== undefined ? o.bodyBytes : o.body);
      if (body !== undefined) changed = true;
      if (!changed) out = { k: 'pass' };
    }
    B.done(stringify(out), body);
  }
  G.$done = done;

  // ---- network --------------------------------------------------------------
  function policyOf(opts) {
    let p;
    if (flavor === 'qx') p = opts.opts && typeof opts.opts === 'object' ? opts.opts.policy : undefined;
    else if (flavor === 'loon') p = opts.node !== undefined ? opts.node : opts.policy;
    else p = opts.policy;
    return p === undefined || p === null ? null : StringC(p);
  }
  function timeoutOf(opts) {
    const t = opts.timeout;
    if (typeof t !== 'number' || !(t > 0)) return null;
    // Surge gives seconds; Loon and Quantumult X give milliseconds.
    return flavor === 'surge' ? Math.ceil(t * 1000) : Math.ceil(t);
  }
  function redirectOf(opts) {
    if (opts['auto-redirect'] === false) return false;
    if (opts.opts && typeof opts.opts === 'object' && opts.opts.redirection === false) return false;
    return true;
  }

  // onResult(error | null, meta {status, headers}, Uint8Array)
  function startFetch(method, opts, onResult) {
    if (typeof opts === 'string') opts = { url: opts };
    if (opts === null || typeof opts !== 'object') opts = {};
    const meta = {
      method: StringC(method || opts.method || 'GET').toUpperCase(),
      url: text(opts.url),
      headers: headerList(opts.headers) || [],
      policy: policyOf(opts),
      timeoutMs: timeoutOf(opts),
      autoRedirect: redirectOf(opts),
    };
    const body = bodyValue(opts.bodyBytes !== undefined ? opts.bodyBytes : opts.body);
    const id = B.fetch(stringify(meta), body);
    if (id < 0) {
      PromiseC.resolve().then(() => onResult('request limit reached', null, null));
      return;
    }
    pending.set(id, onResult);
  }

  function makeHttpClient() {
    const c = {};
    const methods = ['get', 'post', 'put', 'delete', 'head', 'patch', 'options'];
    for (let i = 0; i < methods.length; i++) {
      const m = methods[i];
      c[m] = function (opts, cb) {
        const bin = opts !== null && typeof opts === 'object' && opts['binary-mode'] === true;
        startFetch(m.toUpperCase(), opts, (err, meta, bytes) => {
          if (typeof cb !== 'function') return;
          if (err !== null) {
            cb(err, null, null);
            return;
          }
          const data = bin ? bytes : B.decode(bytes);
          const resp = { status: meta.status, headers: headerObject(meta.headers) };
          if (flavor === 'loon') resp.body = data;
          cb(null, resp, data);
        });
      };
    }
    return c;
  }

  // ---- storage, notifications -----------------------------------------------
  function storeRead(key) {
    const v = B.get(text(key));
    return v === undefined ? null : v;
  }
  function storeWrite(value, key) {
    return B.set(text(key), value === undefined || value === null ? null : StringC(value));
  }
  function notify(title, subtitle, body, opts) {
    let open = null;
    let media = null;
    if (typeof opts === 'string') {
      open = opts;
    } else if (opts !== null && typeof opts === 'object') {
      const o = opts['open-url'] !== undefined ? opts['open-url'] : opts.openUrl !== undefined ? opts.openUrl : opts.url;
      const m = opts['media-url'] !== undefined ? opts['media-url'] : opts.mediaUrl;
      if (o !== undefined && o !== null) open = StringC(o);
      if (m !== undefined && m !== null) media = StringC(m);
    }
    B.notify(text(title), text(subtitle), text(body), open, media);
  }

  if (flavor === 'qx') {
    G.$task = {
      fetch(opts) {
        return new PromiseC((resolve, reject) => {
          startFetch(null, opts, (err, meta, bytes) => {
            if (err !== null) {
              reject({ error: err });
              return;
            }
            const r = { statusCode: meta.status, headers: headerObject(meta.headers) };
            lazy(r, 'body', () => B.decode(bytes));
            lazy(r, 'bodyBytes', () => bytes.buffer);
            resolve(r);
          });
        });
      },
    };
    G.$prefs = {
      valueForKey: (key) => storeRead(key),
      setValueForKey: (value, key) => storeWrite(value, key),
      removeValueForKey: (key) => B.set(text(key), null),
      removeAllValues: () => B.clear(),
    };
    G.$notify = (title, subtitle, body, opts) => notify(title, subtitle, body, opts);
  } else {
    G.$httpClient = makeHttpClient();
    G.$persistentStore = { read: storeRead, write: storeWrite };
    G.$notification = { post: (title, subtitle, body, opts) => notify(title, subtitle, body, opts) };
    G.$utils = {
      ungzip(data) {
        const b = bytesValue(data);
        if (b === undefined) return null;
        const out = B.ungzip(b);
        return out === undefined ? null : out;
      },
    };
    G.$script = { name: input.name, type: input.scriptType, startTime: new Date() };
    if (flavor === 'surge') {
      G.$environment = {
        'surge-version': input.version,
        'surge-build': input.build,
        language: input.language,
        system: input.system,
      };
    } else {
      G.$loon = 'Loon ' + input.version + ' (' + input.build + ')';
    }
  }

  if (input.argument !== null && input.argument !== undefined) G.$argument = input.argument;

  // ---- console, timers -------------------------------------------------------
  function fmt(v) {
    if (typeof v === 'string') return v;
    if (v instanceof Error) return StringC(v);
    if (v !== null && typeof v === 'object') {
      try {
        return stringify(v);
      } catch (e) {
        return StringC(v);
      }
    }
    return StringC(v);
  }
  function logger(level) {
    return function () {
      let s = level;
      for (let i = 0; i < arguments.length; i++) s += (i === 0 ? '' : ' ') + fmt(arguments[i]);
      B.log(s);
    };
  }
  G.console = {
    log: logger(''),
    info: logger(''),
    debug: logger(''),
    warn: logger('[warn] '),
    error: logger('[error] '),
  };

  G.setTimeout = function (fn, ms) {
    const extra = Array.prototype.slice.call(arguments, 2);
    const id = B.timer(typeof ms === 'number' && ms > 0 ? ms : 0);
    if (id < 0) throw new Error('too many timers');
    if (typeof fn === 'function') timers.set(id, () => fn.apply(undefined, extra));
    return id;
  };
  G.clearTimeout = function (id) {
    if (timers.delete(id)) B.cancel(id);
  };

  // ---- control object, kept by Rust ------------------------------------------
  return {
    fire(id) {
      const f = timers.get(id);
      timers.delete(id);
      if (f !== undefined) f();
    },
    deliver(id, err, metaJson, bytes) {
      const cb = pending.get(id);
      pending.delete(id);
      if (cb === undefined) return;
      if (err !== null && err !== undefined) cb(StringC(err), null, null);
      else cb(null, parse(metaJson), bytes);
    },
  };
});
