import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import admin from 'firebase-admin';
import { createSecurityMonitorRouter, cleanIndicator } from './security-monitor.js';

if (!admin.apps.length) admin.initializeApp({ projectId: process.env.GCP_PROJECT_ID });
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet());
const allowedOrigins = (process.env.FRONTEND_ORIGIN || '').split(',').map(v => v.trim()).filter(Boolean);
app.use(cors({ origin(origin, callback) { if (!origin || allowedOrigins.includes(origin)) return callback(null, true); return callback(new Error('Origin not allowed by CORS.')); }, methods: ['GET','POST'], allowedHeaders: ['Content-Type','Authorization'] }));
app.use(express.json({ limit: '64kb' }));
app.get('/health', (_req,res) => res.json({ ok:true, service:'hackcrack-api', mode:'defensive-telemetry' }));

async function requireAuth(req,res,next) {
  try {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) return res.status(401).json({ error:'Authentication required.' });
    const decoded = await admin.auth().verifyIdToken(header.slice(7));
    req.user = { uid:decoded.uid, email:decoded.email || null };
    return next();
  } catch { return res.status(401).json({ error:'Invalid or expired session.' }); }
}
const limiter = rateLimit({ windowMs:15*60*1000, limit:120, standardHeaders:'draft-7', legacyHeaders:false });
async function audit(action, details) {
  const db = admin.firestore();
  await db.collection('audit_events').add({ createdAt:admin.firestore.FieldValue.serverTimestamp(), action, details, actor:details.uid || null });
}
app.use('/api', limiter, requireAuth);
app.use('/api/security', createSecurityMonitorRouter({ audit }));
app.use((err,_req,res,_next) => { res.status(500).json({ error:'Request could not be completed.' }); });
const port = process.env.PORT || 8080;
app.listen(port, '0.0.0.0', () => console.log('HackCrack API listening on ' + port));
