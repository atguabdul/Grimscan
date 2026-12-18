import { decode } from 'jsonwebtoken';

function identity(req, res, next, token) {
  // ruleid: jwt-decode-used-as-verify
  req.user = jwt.decode(token);
  // ruleid: jwt-decode-used-as-verify
  res.locals.user = jsonwebtoken.decode(token);
  // ruleid: jwt-decode-used-as-verify
  if (decode(token).admin) next();
  // ruleid: jwt-decode-used-as-verify
  return next(jose.decodeJwt(token));
}

function checked(token, key) {
  jwt.verify(token, key, { algorithms: ['RS256'] });
  // ok: jwt-decode-used-as-verify
  return jwt.decode(token);
}

async function checkedJose(token, key) {
  await jose.jwtVerify(token, key, { algorithms: ['RS256'] });
  // ok: jwt-decode-used-as-verify
  return jose.decodeJwt(token);
}

function algorithms(token, key, payload) {
  // ruleid: jwt-verify-without-algorithms
  jwt.verify(token, key);
  // ruleid: jwt-verify-without-algorithms
  jwt.verify(token, key, {});
  // ruleid: jwt-verify-without-algorithms
  jsonwebtoken.verify(token, key, { issuer: 'example' });
  // ok: jwt-verify-without-algorithms
  jwt.verify(token, key, { algorithms: ['HS256'] });
  // ok: jwt-verify-without-algorithms
  jwt.verify(token, key, { issuer: 'example', algorithms: ['RS256'] });

  // ruleid: jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ['none'] });
  // ruleid: jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ['RS256', 'none'], issuer: 'example' });
  // ruleid: jwt-none-algorithm
  jwt.sign(payload, null, { algorithm: 'none' });
  // ok: jwt-none-algorithm
  jwt.sign(payload, key, { algorithm: 'RS256' });
  // ok: jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ['RS256'] });
}

const SECRET = 'changeme';
function secrets(payload, token, config) {
  // ruleid: jwt-hardcoded-secret
  jwt.sign(payload, 'secret');
  // ruleid: jwt-hardcoded-secret
  jwt.verify(token, SECRET, { algorithms: ['HS256'] });
  // ruleid: jwt-hardcoded-secret
  jwt.sign(payload, process.env.JWT_SECRET || 'dev');
  // ok: jwt-hardcoded-secret
  jwt.sign(payload, process.env.JWT_SECRET);
  // ok: jwt-hardcoded-secret
  jwt.verify(token, config.publicKey, { algorithms: ['RS256'] });
  // ok: jwt-hardcoded-secret
  jwt.sign(payload, fs.readFileSync('private.pem'), { algorithm: 'RS256' });
}

// Arrow-function handlers: decode is fine when the same handler also verifies.
router.get('/peek', (req, res) => {
  // ok: jwt-decode-used-as-verify
  const peek = jwt.decode(req.headers.token);
  const claims = jwt.verify(req.headers.token, process.env.JWT_KEY, { algorithms: ['HS256'] });
  res.json({ peek, claims });
});
const decodeOnly = async (req, res, next) => {
  // ruleid: jwt-decode-used-as-verify
  req.user = jwt.decode(req.headers.token);
  next();
};
