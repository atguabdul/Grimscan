function helpers(req, request, target) {
  const changes = request.body;
  // ruleid: prototype-pollution-deep-merge-request
  _.merge(target, changes);
  // ruleid: prototype-pollution-deep-merge-request
  _.mergeWith(target, req.query, customizer);
  // ruleid: prototype-pollution-deep-merge-request
  _.defaultsDeep(target, req.body);
  // ruleid: prototype-pollution-deep-merge-request
  _.set(target, req.params.key, 1);
  // ruleid: prototype-pollution-deep-merge-request
  _.setWith(target, request.query.path, 1, Object);
  // ruleid: prototype-pollution-deep-merge-request
  _.zipObjectDeep(req.body.keys, values);
  // ruleid: prototype-pollution-deep-merge-request
  lodash.merge(target, req.body);
  // ruleid: prototype-pollution-deep-merge-request
  merge(target, req.query);
  // ruleid: prototype-pollution-deep-merge-request
  deepmerge(target, request.params);
  // ruleid: prototype-pollution-deep-merge-request
  deepExtend(target, changes);
  // ruleid: prototype-pollution-deep-merge-request
  extend(true, target, changes);
  // ruleid: prototype-pollution-deep-merge-request
  $.extend(true, target, changes);
  // ruleid: prototype-pollution-deep-merge-request
  dotProp.set(target, req.body.path, 1);
  // ruleid: prototype-pollution-deep-merge-request
  objectPath.set(target, req.query.path, 1);
  // ruleid: prototype-pollution-deep-merge-request
  setValue(target, req.params.key, 1);
  // ruleid: prototype-pollution-deep-merge-request
  jsonpatch.apply(target, changes);
  // ok: prototype-pollution-deep-merge-request
  _.set(target, 'ui.theme', req.body.theme);
  // ok: prototype-pollution-deep-merge-request
  _.zipObjectDeep(['ui.theme'], req.body.values);
  // ok: prototype-pollution-deep-merge-request
  merge(target, JSON.parse(req.body.text, reviver));
  // ok: prototype-pollution-deep-merge-request
  deepmerge(target, sanitizeSettings(changes));
  // ok: prototype-pollution-deep-merge-request
  extend(false, target, changes);
}

function direct(req, target) {
  // ruleid: prototype-pollution-computed-key-assignment
  target[req.body.a][req.body.b] = 1;
  // ok: prototype-pollution-computed-key-assignment
  target[req.body.a]['theme'] = req.body.value;
}

function nested(request, target) {
  const { k1, k2, v } = request.body;
  // ruleid: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

function checked(request, target) {
  const { k1, k2, v } = request.body;
  if (k1 === '__proto__') return;
  // ok: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

function blocked(request, target) {
  const { k1, k2, v } = request.body;
  if (['__proto__', 'constructor', 'prototype'].includes(k1)) return;
  // ok: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

function owned(request, target) {
  const { k1, k2, v } = request.body;
  if (!Object.prototype.hasOwnProperty.call(target, k1)) return;
  // ok: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

function dictionary(request) {
  const { k1, k2, v } = request.body;
  const target = Object.create(null);
  // ok: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

function mapped(request) {
  const { k1, k2, v } = request.body;
  const target = new Map();
  // ok: prototype-pollution-computed-key-assignment
  target[k1][k2] = v;
}

async function koaHandler(ctx, target) {
  // ruleid: prototype-pollution-computed-key-assignment
  target[ctx.params.first][ctx.request.body.second] = 1;
  // ok: prototype-pollution-computed-key-assignment
  target[ctx.body.first][ctx.body.second] = 1;
  const { first, second } = ctx.query;
  // ruleid: prototype-pollution-computed-key-assignment
  target[first][second] = 1;
  const { a, b } = ctx.body;
  // ok: prototype-pollution-computed-key-assignment
  target[a][b] = 1;
}
