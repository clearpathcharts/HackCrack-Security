import crypto from 'node:crypto';
import { isIP } from 'node:net';
const WINDOW_MS=60_000;
const MAX_EVENTS=20_000;
const events=[];
const ALLOWED=new Set(['auth_failed','connection_attempt','firewall_deny','http_rate_limit']);
export function normalizeSecurityEvent(input,now=Date.now()){
 if(!input||!ALLOWED.has(input.event_type))throw new Error('Unsupported security event type.');
 if(typeof input.source_ip!=='string'||isIP(input.source_ip)!==4&&isIP(input.source_ip)!==6)throw new Error('source_ip must be a valid IPv4 or IPv6 address.');
 const timestamp=input.timestamp?Date.parse(input.timestamp):now;
 if(!Number.isFinite(timestamp)||Math.abs(now-timestamp)>5*60_000)throw new Error('Event timestamp must be within five minutes of ingestion.');
 const port=input.destination_port==null?null:Number(input.destination_port);
 if(port!==null&&(!Number.isInteger(port)||port<1||port>65535))throw new Error('destination_port must be between 1 and 65535.');
 return {id:crypto.randomUUID(),event_type:input.event_type,source_ip:input.source_ip,destination_port:port,protocol:typeof input.protocol==='string'?input.protocol.slice(0,12).toUpperCase():null,timestamp:new Date(timestamp).toISOString(),sensor_id:typeof input.sensor_id==='string'?input.sensor_id.replace(/[^a-zA-Z0-9_.:-]/g,'').slice(0,80):'unspecified'};
}
export function evaluateEventWindow(row,history){
 const recent=[...history,row].filter(e=>e.source_ip===row.source_ip&&Date.parse(row.timestamp)-Date.parse(e.timestamp)<=WINDOW_MS&&Date.parse(row.timestamp)>=Date.parse(e.timestamp));
 const failed=recent.filter(e=>e.event_type==='auth_failed').length;
 const connections=recent.filter(e=>['connection_attempt','firewall_deny'].includes(e.event_type));
 const ports=new Set(connections.map(e=>e.destination_port).filter(Number.isInteger));
 const tcp=recent.filter(e=>e.event_type==='connection_attempt'&&e.protocol==='TCP').length;
 const alerts=[];
 if(failed>=8)alerts.push({rule:'AUTH_FAILURE_BURST',severity:'high',count:failed,window_seconds:60,description:'Repeated failed authentication events from one observed source address.'});
 if(ports.size>=12&&connections.length>=15)alerts.push({rule:'POSSIBLE_PORT_SCAN',severity:'medium',count:connections.length,distinct_ports:ports.size,window_seconds:60,description:'Connection attempts reached many destination ports in a short window.'});
 if(tcp>=100)alerts.push({rule:'TCP_CONNECTION_SURGE',severity:'medium',count:tcp,window_seconds:60,description:'High volume of TCP connection attempts. This heuristic does not confirm a SYN flood.'});
 return alerts.map(a=>({...a,alert_id:crypto.randomUUID(),observed_source_ip:row.source_ip,first_seen:recent[0]?.timestamp||row.timestamp,last_seen:row.timestamp,confidence:'heuristic',attribution:'An IP address identifies an observed network endpoint, not a confirmed person.'}));
}
export function analyzeSecurityEvent(input,now=Date.now()){
 const row=normalizeSecurityEvent(input,now);events.push(row);while(events.length>MAX_EVENTS)events.shift();
 const history=events.filter(e=>e.id!==row.id&&e.source_ip===row.source_ip&&now-Date.parse(e.timestamp)<=WINDOW_MS);
 const alerts=evaluateEventWindow(row,history);
 return {event:row,alerts,source_scope:row.source_ip.startsWith('127.')||row.source_ip==='::1'?'loopback_or_local':'network_address_observed',note:'Authorized sensor telemetry only. No scanning, probing or third-party access is performed.'};
}
export function resetDetectionState(){events.length=0;}
