import { Router } from 'express';
import crypto from 'node:crypto';
import admin from 'firebase-admin';
import { analyzeSecurityEvent } from './detection.js';

export function createSecurityMonitorRouter({ audit }) {
  const router = Router();
  const db = admin.firestore();

  router.post('/events', async (req, res) => {
    try {
      const result = analyzeSecurityEvent(req.body || {});
      await db.collection('security_events').doc(result.event.id).set({
        ...result.event, createdBy: req.user.uid,
        receivedAt: admin.firestore.FieldValue.serverTimestamp()
      });
      for (const alert of result.alerts) {
        await db.collection('security_alerts').doc(alert.alert_id).set({
          ...alert, createdBy: req.user.uid, review_status: 'needs_human_review',
          createdAt: admin.firestore.FieldValue.serverTimestamp()
        });
      }
      await audit('security_event_ingested', {
        eventId: result.event.id, eventType: result.event.event_type,
        alertCount: result.alerts.length, uid: req.user.uid
      });
      res.status(201).json(result);
    } catch (error) {
      res.status(400).json({ error: error.message || 'Invalid security event.' });
    }
  });

  router.get('/alerts', async (_req, res) => {
    const snap = await db.collection('security_alerts').orderBy('createdAt', 'desc').limit(100).get();
    res.json(snap.docs.map(doc => ({ id: doc.id, ...doc.data() })));
  });

  router.post('/alerts/:id/review', async (req, res) => {
    const status = req.body?.review_status;
    if (!['reviewed', 'false_positive', 'escalated'].includes(status)) {
      return res.status(400).json({ error: 'Invalid review status.' });
    }
    const ref = db.collection('security_alerts').doc(req.params.id);
    const doc = await ref.get();
    if (!doc.exists) return res.status(404).json({ error: 'Alert not found.' });
    await ref.update({
      review_status: status, reviewedBy: req.user.uid,
      reviewedAt: admin.firestore.FieldValue.serverTimestamp(),
      review_note: typeof req.body?.review_note === 'string' ? req.body.review_note.slice(0, 1000) : null
    });
    await audit('security_alert_reviewed', { alertId: req.params.id, status, uid: req.user.uid });
    res.json({ ok: true, id: req.params.id, review_status: status });
  });

  return router;
}
