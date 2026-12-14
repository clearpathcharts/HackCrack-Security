import { Router } from 'express';
import crypto from 'node:crypto';
import { isIP } from 'node:net';
import admin from 'firebase-admin';
import { normalizeSecurityEvent, evaluateEventWindow } from './detection.js';

export function cleanIndicator(type,value){
 if(typeof value!=='string'||value.length>2048)throw new Error('Indicator value is required and must be under 2048 characters.');
 const raw=value.trim();
 if(type==='ip'){
  if(!isIP(raw))throw new Error('Enter a valid IPv4 or IPv6 address.');
  return raw;
 }
 if(type==='sha256'){
  if(!/^[a-fA-F0-9]{64}$/.test(raw))throw new Error('SHA-256 indicators must contain exactly 64 hexadecimal characters.');
  return raw.toLowerCase();
 }
 if(type==='domain'){
  const host=raw.toLowerCase().replace(/\.$/,'');
  if(host.length>253||!host.includes('.')||!host.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))throw new Error('Enter a valid domain name.');
  return host;
 }
 if(type==='url'){
  let u;try{u=new URL(raw)}catch{throw new Error('Enter a valid HTTP or HTTPS URL.')}
  if(!['http:','https:'].includes(u.protocol)||u.username||u.password)throw new Error('Only HTTP/HTTPS URLs without embedded credentials are accepted.');
  return u.origin+u.pathname;
 }
 throw new Error('Unsupported indicator type.');
}
export function createSecurityMonitorRouter({audit,decoyEnabled=false}){
 const router=Router(),db=admin.firestore();
 router.post('/events',async(req,res)=>{
  try{
   const row=normalizeSecurityEvent(req.body||{});
   const cutoff=Date.parse(row.timestamp)-60_000;
   const snap=await db.collection('security_events').where('source_ip','==',row.source_ip).limit(500).get();
   const history=snap.docs.map(d=>d.data()).filter(e=>Date.parse(e.timestamp)>=cutoff&&Date.parse(e.timestamp)<=Date.parse(row.timestamp));
   const alerts=evaluateEventWindow(row,history);
   await db.collection('security_events').doc(row.id).set({...row,createdBy:req.user.uid,receivedAt:admin.firestore.FieldValue.serverTimestamp()});
   for(const alert of alerts)await db.collection('security_alerts').doc(alert.alert_id).set({...alert,createdBy:req.user.uid,review_status:'needs_human_review',createdAt:admin.firestore.FieldValue.serverTimestamp()});
   await audit('security_event_ingested',{eventId:row.id,eventType:row.event_type,alertCount:alerts.length,uid:req.user.uid});
   res.status(201).json({event:row,alerts,note:'Correlated against recent persisted events from this observed source IP. Heuristic alerts require human review.'});
  }catch(e){res.status(400).json({error:e.message||'Invalid security event.'})}
 });
 router.get('/alerts',async(_req,res)=>{
  const snap=await db.collection('security_alerts').orderBy('createdAt','desc').limit(100).get();
  res.json(snap.docs.map(d=>({id:d.id,...d.data()})));
 });
 router.post('/alerts/:id/review',async(req,res)=>{
  const status=req.body?.review_status;
  if(!['reviewed','false_positive','escalated'].includes(status))return res.status(400).json({error:'Invalid review status.'});
  const ref=db.collection('security_alerts').doc(req.params.id),doc=await ref.get();
  if(!doc.exists)return res.status(404).json({error:'Alert not found.'});
  await ref.update({review_status:status,reviewedBy:req.user.uid,reviewedAt:admin.firestore.FieldValue.serverTimestamp(),review_note:typeof req.body?.review_note==='string'?req.body.review_note.slice(0,1000):null});
  await audit('security_alert_reviewed',{alertId:req.params.id,status,uid:req.user.uid});
  res.json({ok:true,id:req.params.id,review_status:status});
 });
 router.post('/intel/indicators',async(req,res)=>{
  try{
   const type=req.body?.indicator_type,value=cleanIndicator(type,req.body?.value);
   const fingerprint=crypto.createHash('sha256').update(type+':'+value).digest('hex');
   const existing=await db.collection('threat_indicators').where('fingerprint','==',fingerprint).limit(1).get();
   if(!existing.empty){
    const doc=existing.docs[0];await doc.ref.update({last_seen:admin.firestore.FieldValue.serverTimestamp(),observation_count:admin.firestore.FieldValue.increment(1)});
    return res.status(200).json({id:doc.id,duplicate:true,review_status:doc.data().review_status,indicator_type:type,value});
   }
   const ref=db.collection('threat_indicators').doc();
   const record={id:ref.id,indicator_type:type,value,fingerprint,source:typeof req.body?.source==='string'?req.body.source.slice(0,80):'investigator_submission',confidence:'unverified',review_status:'needs_human_review',observation_count:1,createdBy:req.user.uid,createdAt:admin.firestore.FieldValue.serverTimestamp(),last_seen:admin.firestore.FieldValue.serverTimestamp()};
   await ref.set(record);await audit('threat_indicator_added',{indicatorId:ref.id,type,fingerprint,uid:req.user.uid});
   res.status(201).json({...record,createdAt:null,last_seen:null});
  }catch(e){res.status(400).json({error:e.message||'Invalid indicator.'})}
 });
 router.get('/intel/indicators',async(_req,res)=>{
  const snap=await db.collection('threat_indicators').orderBy('last_seen','desc').limit(200).get();
  res.json(snap.docs.map(d=>({id:d.id,...d.data(),fingerprint:undefined})));
 });
 if(decoyEnabled){
  router.all('/decoy/:slug',async(req,res)=>{
   const remote=req.ip||req.socket.remoteAddress||'unknown';
   await db.collection('decoy_observations').add({observed_ip:remote,method:req.method,path:'/decoy/'+String(req.params.slug).slice(0,80),user_agent:String(req.get('user-agent')||'').slice(0,300),observedAt:admin.firestore.FieldValue.serverTimestamp(),payload_saved:false,classification:'unreviewed_decoy_interaction'});
   res.status(404).send('Not found');
  });
 }
 return router;
}
