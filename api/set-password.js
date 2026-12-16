/**
 * Vercel serverless function: lets an ADMIN set another staff member's password.
 *
 * Browsers cannot change someone else's Firebase password, so this runs on the server
 * with the Firebase Admin SDK. It only works when:
 *   1. the caller sends a valid Firebase sign-in token,
 *   2. that caller's staff record (Firestore: staff/<uid>) is an active admin,
 *   3. the target is an existing staff login (<username>@smilewell.dental).
 *
 * Setup: add the environment variable FIREBASE_SERVICE_ACCOUNT in Vercel
 * (the full contents of the service-account JSON key), then redeploy.
 */
const admin = require('firebase-admin');

const DOMAIN = (process.env.STAFF_EMAIL_DOMAIN || 'smilewell.dental').toLowerCase();

function init() {
  if (admin.apps.length) return;
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error('missing-service-account');
  const sa = JSON.parse(raw);
  if (sa.private_key) sa.private_key = sa.private_key.replace(/\\n/g, '\n');
  admin.initializeApp({ credential: admin.credential.cert(sa) });
}

function isAdminDoc(d) {
  const type = String(d.type || '').trim().toLowerCase();
  const role = String(d.role || '').trim().toLowerCase();
  return type === 'admin' || (!type && /^admin/.test(role));
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'method-not-allowed' });
  }
  try { init(); } catch (e) { return res.status(500).json({ error: 'server-not-configured' }); }

  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!m) return res.status(401).json({ error: 'missing-token' });

  let decoded;
  try { decoded = await admin.auth().verifyIdToken(m[1], true); }
  catch (e) { return res.status(401).json({ error: 'invalid-token' }); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  body = body || {};
  const email = String(body.email || '').trim().toLowerCase();
  const pw = String(body.newPassword || '');

  if (!email.endsWith('@' + DOMAIN)) return res.status(400).json({ error: 'bad-email' });
  if (pw.length < 6 || pw.length > 128) return res.status(400).json({ error: 'weak-password' });

  try {
    const db = admin.firestore();
    const me = await db.doc('staff/' + decoded.uid).get();
    if (!me.exists || me.data().active === false || !isAdminDoc(me.data())) {
      return res.status(403).json({ error: 'not-admin' });
    }

    let target;
    try { target = await admin.auth().getUserByEmail(email); }
    catch (e) { return res.status(404).json({ error: 'user-not-found' }); }
    if (target.uid === decoded.uid) return res.status(400).json({ error: 'self' });

    const tdoc = await db.doc('staff/' + target.uid).get();
    if (!tdoc.exists) return res.status(404).json({ error: 'not-staff' });

    await admin.auth().updateUser(target.uid, { password: pw });
    await admin.auth().revokeRefreshTokens(target.uid);   // sign them out everywhere
    return res.status(200).json({ ok: true });
  } catch (e) {
    return res.status(500).json({ error: 'update-failed' });
  }
};
