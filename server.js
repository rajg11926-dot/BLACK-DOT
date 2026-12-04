server.js
 
require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');
const admin = require('firebase-admin');
const Razorpay = require('razorpay');

// Firebase Admin initialization
const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_PATH 
  ? require(process.env.FIREBASE_SERVICE_ACCOUNT_PATH) 
  : null;

if (serviceAccount) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });
}

const db = admin.firestore();
const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID || 'dummy_key',
  key_secret: process.env.RAZORPAY_KEY_SECRET || 'dummy_secret'
});

const app = express();
app.use(cors());

// Razorpay Webhook Handler
app.post('/api/payment/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.headers['x-razorpay-signature'];
  const expectedSignature = crypto
    .createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET || 'secret')
    .update(req.body)
    .digest('hex');

  if (signature !== expectedSignature) {
    return res.status(400).json({ error: 'Invalid webhook signature' });
  }

  const event = JSON.parse(req.body.toString());
  if (event.event === 'payment.captured') {
    const payment = event.payload.payment.entity;
    const { uid, planKey } = payment.notes || {};

    if (uid && planKey) {
      const now = Date.now();
      const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
      const userRef = db.collection('users').doc(uid);

      await db.runTransaction(async (t) => {
        const doc = await t.get(userRef);
        const currentExpiry = doc.exists && doc.data().planExpiresAt > now ? doc.data().planExpiresAt : now;
        t.set(userRef, {
          plan: planKey,
          planExpiresAt: currentExpiry + sevenDaysMs,
          lastPaymentId: payment.id,
          updatedAt: now
        }, { merge: true });

        t.set(db.collection('payments').doc(payment.id), {
          uid,
          planKey,
          amount: payment.amount / 100,
          status: 'CAPTURED',
          capturedAt: now
        });
      });
    }
  }

  return res.status(200).json({ received: true });
});

app.use(express.json());

// Auth Middleware
async function verifyGoogleUser(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized: Missing token' });

  try {
    const decoded = await admin.auth().verifyIdToken(token);
    if (!decoded.email_verified) {
      return res.status(403).json({ error: 'Google email not verified' });
    }
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Plan Gate Middleware
async function requireActivePlan(req, res, next) {
  const userRef = db.collection('users').doc(req.user.uid);
  const snap = await userRef.get();
  if (!snap.exists) {
    return res.status(403).json({ error: 'NO_ACTIVE_PLAN', message: 'Activate 3-day trial or buy a plan first.' });
  }

  const data = snap.data();
  const now = Date.now();
  const trialActive = data.plan === 'TRIAL_3_DAYS' && data.trialExpiresAt > now;
  const paidActive = (data.plan === 'WEEKLY_49' || data.plan === 'WEEKLY_89') && data.planExpiresAt > now;

  if (!trialActive && !paidActive) {
    return res.status(403).json({ error: 'PLAN_EXPIRED', message: 'Trial or plan expired. Payment required.' });
  }

  req.account = data;
  req.effectivePlan = paidActive ? data.plan : 'TRIAL_3_DAYS';
  next();
}

function generatePairCode() {
  return 'PG-' + Math.floor(100000 + Math.random() * 900000);
}

// User Profile Endpoint
app.get('/api/me', verifyGoogleUser, async (req, res) => {
  const { uid, email, name } = req.user;
  const userRef = db.collection('users').doc(uid);
  const snap = await userRef.get();

  if (!snap.exists) {
    const pairCode = generatePairCode();
    const initialData = {
      uid,
      email,
      name: name || email.split('@')[0],
      plan: 'NONE',
      trialUsed: false,
      trialExpiresAt: 0,
      planExpiresAt: 0,
      pairCode,
      createdAt: Date.now()
    };
    await userRef.set(initialData);
    await db.collection('devices').doc(pairCode).set({
      pairCode,
      ownerUid: uid,
      childName: 'Child Device #1',
      locked: false,
      screenLimit: '2h 30m',
      blocked: { youtube: false, freefire: false, instagram: false, snapchat: false },
      cameraOn: false,
      mirrorOn: false,
      gps: '23.0225° N, 72.5714° E',
      alertMessage: '',
      logs: [`Account created for ${email}`]
    });
    return res.json(initialData);
  }

  return res.json(snap.data());
});

// Trial Activation
app.post('/api/trial/activate', verifyGoogleUser, async (req, res) => {
  const userRef = db.collection('users').doc(req.user.uid);
  const threeDaysMs = 3 * 24 * 60 * 60 * 1000;

  try {
    const result = await db.runTransaction(async (t) => {
      const snap = await t.get(userRef);
      if (!snap.exists) throw new Error('USER_NOT_FOUND');
      const data = snap.data();

      if (data.trialUsed) {
        throw new Error('TRIAL_ALREADY_USED');
      }

      const now = Date.now();
      const updated = {
        plan: 'TRIAL_3_DAYS',
        trialUsed: true,
        trialExpiresAt: now + threeDaysMs
      };
      t.update(userRef, updated);
      return { ...data, ...updated };
    });

    return res.json({ success: true, user: result });
  } catch (err) {
    if (err.message === 'TRIAL_ALREADY_USED') {
      return res.status(403).json({ error: '3-Day Free Trial already used on this Google account.' });
    }
    return res.status(500).json({ error: err.message });
  }
});

// Razorpay Order Creation
app.post('/api/payment/create-order', verifyGoogleUser, async (req, res) => {
  const { planKey } = req.body;
  const PLANS = {
    WEEKLY_49: { amount: 4900, label: 'Plan 1 Basic (1 Week)' },
    WEEKLY_89: { amount: 8900, label: 'Plan 2 All Features (1 Week)' }
  };

  if (!PLANS[planKey]) {
    return res.status(400).json({ error: 'Invalid plan selected' });
  }

  const order = await razorpay.orders.create({
    amount: PLANS[planKey].amount,
    currency: 'INR',
    receipt: `rcpt_${req.user.uid.slice(0, 8)}_${Date.now()}`,
    notes: {
      uid: req.user.uid,
      email: req.user.email,
      planKey
    }
  });

  return res.json({
    keyId: process.env.RAZORPAY_KEY_ID || 'dummy_key',
    orderId: order.id,
    amount: order.amount,
    currency: order.currency,
    planLabel: PLANS[planKey].label
  });
});

// Device Control Endpoint
app.post('/api/device/control', verifyGoogleUser, requireActivePlan, async (req, res) => {
  const { action, appKey, value } = req.body;
  const pairCode = req.account.pairCode;
  const deviceRef = db.collection('devices').doc(pairCode);
  const deviceSnap = await deviceRef.get();

  if (!deviceSnap.exists) return res.status(404).json({ error: 'Device not found' });
  const dev = deviceSnap.data();
  const plan = req.effectivePlan;
  const updates = {};
  let logEntry = '';

  if (action === 'TOGGLE_LOCK') {
    if (plan !== 'WEEKLY_89' && plan !== 'TRIAL_3_DAYS') {
      return res.status(403).json({ error: 'Phone Lock requires 3-Day Trial or Plan 2 (₹89).' });
    }
    updates.locked = !dev.locked;
    logEntry = updates.locked ? 'Device locked by Parent' : 'Device unlocked by Parent';
  } else if (action === 'TOGGLE_APP') {
    const nextState = !dev.blocked[appKey];
    const currentBlockedCount = Object.values(dev.blocked).filter(Boolean).length;
    if (nextState && plan === 'WEEKLY_49' && currentBlockedCount >= 2) {
      return res.status(403).json({ error: 'Plan 1 allows maximum 2 blocked apps. Upgrade to Plan 2.' });
    }
    updates[`blocked.${appKey}`] = nextState;
    logEntry = `${appKey} ${nextState ? 'blocked' : 'unblocked'}`;
  } else if (action === 'TOGGLE_CAMERA') {
    if (plan !== 'WEEKLY_89') return res.status(403).json({ error: 'Live Camera requires Plan 2 (₹89).' });
    updates.cameraOn = !dev.cameraOn;
    logEntry = `Safety Camera ${updates.cameraOn ? 'ON' : 'OFF'}`;
  } else if (action === 'TOGGLE_MIRROR') {
    if (plan !== 'WEEKLY_89') return res.status(403).json({ error: 'Screen Mirror requires Plan 2 (₹89).' });
    updates.mirrorOn = !dev.mirrorOn;
    logEntry = `Screen Mirror ${updates.mirrorOn ? 'ON' : 'OFF'}`;
  } else if (action === 'SET_SCREEN_LIMIT') {
    updates.screenLimit = value;
    logEntry = `Screen time limit set to ${value}`;
  } else if (action === 'SEND_ALERT') {
    updates.alertMessage = String(value || '').slice(0, 140);
    logEntry = `Urgent Alert sent: "${updates.alertMessage}"`;
  } else if (action === 'RENAME_CHILD') {
    updates.childName = String(value || '').slice(0, 40);
    logEntry = `Child renamed to ${updates.childName}`;
  }

  if (logEntry) {
    updates.logs = admin.firestore.FieldValue.arrayUnion(`${new Date().toLocaleTimeString()} - ${logEntry}`);
  }

  await deviceRef.update(updates);
  return res.json({ success: true });
});

// Child Pairing Verification
app.post('/api/child/pair', async (req, res) => {
  const pairCode = String(req.body.pairCode || '').trim().toUpperCase();
  const deviceSnap = await db.collection('devices').doc(pairCode).get();
  if (!deviceSnap.exists) {
    return res.status(404).json({ error: 'Invalid Pairing Code' });
  }
  const ownerSnap = await db.collection('users').doc(deviceSnap.data().ownerUid).get();
  const owner = ownerSnap.data();
  const now = Date.now();
  const isActive =
    (owner.plan === 'TRIAL_3_DAYS' && owner.trialExpiresAt > now) ||
    ((owner.plan === 'WEEKLY_49' || owner.plan === 'WEEKLY_89') && owner.planExpiresAt > now);

  if (!isActive) {
    return res.status(403).json({ error: 'Parent subscription inactive. Ask parent to activate a plan.' });
  }

  return res.json({ success: true, device: deviceSnap.data() });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`ParentGuard server running on http://localhost:${PORT}`));  

