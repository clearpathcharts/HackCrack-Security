import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSecurityEvent, resetDetectionState } from '../backend/src/detection.js';

test('detects repeated failed authentication events', () => {
  resetDetectionState(); const now = Date.now(); let result;
  for (let i=0;i<8;i++) result=analyzeSecurityEvent({event_type:'auth_failed',source_ip:'198.51.100.7',timestamp:new Date(now-(7-i)*1000).toISOString()},now);
  assert.ok(result.alerts.some(a=>a.rule==='AUTH_FAILURE_BURST'));
});

test('detects a possible port scan and avoids identity claims', () => {
  resetDetectionState(); const now=Date.now(); let result;
  for (let i=0;i<15;i++) result=analyzeSecurityEvent({event_type:'connection_attempt',source_ip:'198.51.100.8',destination_port:1000+i,protocol:'TCP',timestamp:new Date(now-(14-i)*1000).toISOString()},now);
  assert.ok(result.alerts.some(a=>a.rule==='POSSIBLE_PORT_SCAN'));
  assert.match(result.alerts[0].attribution,/not a confirmed person/);
});

test('rejects unsupported telemetry types', () => {
  resetDetectionState();
  assert.throws(()=>analyzeSecurityEvent({event_type:'scan_target',source_ip:'1.2.3.4'}),/Unsupported/);
});
