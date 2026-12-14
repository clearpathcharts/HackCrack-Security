import crypto from 'node:crypto';

const WINDOW_MS = 60_000;
const MAX_EVENTS = 20_000;
const events = [];

export function analyzeSecurityEvent(input, now = Date.now()) {
  const allowed = new Set(['auth_failed', 'connection_attempt', 'firewall_deny', 'http_rate_limit']);
  if (!input || !allowed.has(input.event_type)) throw new Error('Unsupported security event type.');
  if (typeof input.source_ip !== 'string' || input.source_ip.length > 64) throw new Error('A normalized source_ip is required.');
  const timestamp = input.timestamp ? Date.parse(input.timestamp) : now;
  if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > 5 * 60_000) throw new Error('Event timestamp must be within five minutes of ingestion.');
  const row = { id: crypto.randomUUID(), event_type: input.event_type, source_ip: input.source_ip, destination_port: Number.isInteger(input.destination_port) ? input.destination_port : null, protocol: typeof input.protocol === 'string' ? input.protocol.slice(0, 12).toUpperCase() : null, timestamp: new Date(timestamp).toISOString(), sensor_id: typeof input.sensor_id === 'string' ? input.sensor_id.slice(0, 80) : 'unspecified' };
  events.push(row);
  while (events.length > MAX_EVENTS) events.shift();
  const recent = events.filter(e => e.source_ip === row.source_ip && timestamp - Date.parse(e.timestamp) <= WINDOW_MS && timestamp >= Date.parse(e.timestamp));
  const failed = recent.filter(e => e.event_type === 'auth_failed').length;
  const connections = recent.filter(e => ['connection_attempt', 'firewall_deny'].includes(e.event_type));
  const ports = new Set(connections.map(e => e.destination_port).filter(Number.isInteger));
  const tcpAttempts = recent.filter(e => e.event_type === 'connection_attempt' && e.protocol === 'TCP').length;
  const alerts = [];
  if (failed >= 8) alerts.push({ rule: 'AUTH_FAILURE_BURST', severity: 'high', count: failed, window_seconds: 60, description: 'Repeated failed authentication events from one observed source address.' });
  if (ports.size >= 12 && connections.length >= 15) alerts.push({ rule: 'POSSIBLE_PORT_SCAN', severity: 'medium', count: connections.length, distinct_ports: ports.size, window_seconds: 60, description: 'Connection attempts reached many destination ports in a short window.' });
  if (tcpAttempts >= 100) alerts.push({ rule: 'TCP_CONNECTION_SURGE', severity: 'medium', count: tcpAttempts, window_seconds: 60, description: 'High volume of TCP connection attempts. This heuristic does not confirm a SYN flood.' });
  return { event: row, alerts: alerts.map(a => ({ ...a, alert_id: crypto.randomUUID(), observed_source_ip: row.source_ip, first_seen: recent[0]?.timestamp || row.timestamp, last_seen: row.timestamp, confidence: 'heuristic', attribution: 'An IP address identifies an observed network endpoint, not a confirmed person.' })), note: 'Detection uses only events supplied by an authorized sensor. It does not scan, probe or access third-party systems.' };
}

export function resetDetectionState() { events.length = 0; }
