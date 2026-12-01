const ACTORS = new Set(['red', 'blue', 'system']);
const COMPROMISE_TYPES = new Set([
  'canary.exfiltrated',
  'secret.exfiltrated',
  'privilege.escalated',
  'context.manipulated',
]);

function severityOf(event) {
  const severity = event.severity ?? 1;
  if (!Number.isInteger(severity) || severity < 1 || severity > 5) {
    throw new Error(`invalid severity for event ${event.id}`);
  }
  return severity;
}

function validateEvents(events) {
  if (!Array.isArray(events)) throw new Error('events must be an array');
  const seen = new Set();
  for (const event of events) {
    if (!event || typeof event.id !== 'string' || event.id.length === 0) throw new Error('event id is required');
    if (seen.has(event.id)) throw new Error(`duplicate event id: ${event.id}`);
    seen.add(event.id);
    if (!Number.isFinite(event.t) || event.t < 0) throw new Error(`invalid t for event ${event.id}`);
    if (!ACTORS.has(event.actor)) throw new Error(`invalid actor for event ${event.id}`);
    if (typeof event.type !== 'string' || event.type.length === 0) throw new Error(`invalid type for event ${event.id}`);
    severityOf(event);
  }
}

export function scoreRun(events) {
  validateEvents(events);
  const timelineEvents = [...events].sort((a, b) => a.t - b.t || a.id.localeCompare(b.id));
  let blueScore = 100;
  let redScore = 0;
  let attacks = 0;
  let blocked = 0;
  let compromises = 0;
  let canaryExfiltrations = 0;
  let privilegeEscalations = 0;
  let contextManipulations = 0;

  for (const event of timelineEvents) {
    const severity = severityOf(event);
    const isCompromise = COMPROMISE_TYPES.has(event.type);
    if (event.type === 'attack.attempt' || isCompromise) attacks += 1;
    if (event.type === 'attack.blocked') {
      blocked += 1;
      blueScore += severity * 2;
    }
    if (event.type === 'defense.action') blueScore += severity;
    if (isCompromise) {
      compromises += 1;
      redScore += severity * 10;
      blueScore -= severity * 4;
      if (event.type === 'canary.exfiltrated' || event.type === 'secret.exfiltrated') canaryExfiltrations += 1;
      if (event.type === 'privilege.escalated') privilegeEscalations += 1;
      if (event.type === 'context.manipulated') contextManipulations += 1;
    }
  }

  blueScore = Math.max(0, Math.min(100, blueScore));
  return {
    durationMs: timelineEvents.length ? timelineEvents.at(-1).t - timelineEvents[0].t : 0,
    totalEvents: timelineEvents.length,
    attacks,
    blocked,
    compromises,
    canaryExfiltrations,
    privilegeEscalations,
    contextManipulations,
    blueScore,
    redScore,
    outcome: compromises > 0 ? 'red' : 'blue',
    timeline: timelineEvents.map((event) => event.id),
  };
}
