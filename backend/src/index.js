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

const publicPhoneLimiter = rateLimit({ windowMs:60*60*1000, limit:5, standardHeaders:'draft-7', legacyHeaders:false });
app.post('/api/public/phone-lookup', publicPhoneLimiter, async (req,res) => {
  const phone = typeof req.body?.phone === 'string' ? req.body.phone.trim() : '';
  if (!/^\\+[1-9]\\d{7,14}$/.test(phone)) return res.status(400).json({ error:'Enter a valid international number in +countrycode format.' });
  const sid = process.env.TWILIO_ACCOUNT_SID;
  const token = process.env.TWILIO_AUTH_TOKEN;
  if (!sid || !token) return res.status(503).json({ error:'Phone lookup is not configured yet. Add Twilio credentials to the backend secret settings.' });
  try {
    const url = 'https://lookups.twilio.com/v2/PhoneNumbers/' + encodeURIComponent(phone) + '?Fields=line_type_intelligence';
    const response = await fetch(url, { headers:{ Authorization:'Basic '+Buffer.from(sid+':'+token).toString('base64') } });
    const data = await response.json();
    if (!response.ok) return res.status(502).json({ error:'The phone lookup provider could not complete this request.' });
    return res.json({ phone_number:data.phone_number, national_format:data.national_format, country_code:data.country_code, valid:data.valid, line_type:data.line_type_intelligence?.type || 'unknown', carrier:data.line_type_intelligence?.carrier_name || 'unknown', note:'Carrier and line-type data are provider signals. They do not identify the subscriber or reveal the sender’s IP address.' });
  } catch { return res.status(502).json({ error:'Phone lookup provider is temporarily unavailable.' }); }
});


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
