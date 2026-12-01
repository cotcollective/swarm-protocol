import { scoreRun } from '../scoring/score.mjs';

const events = await fetch('./sample-run.json').then((response) => response.json());
const result = scoreRun(events);
const byId = new Map(events.map((event) => [event.id, event]));

document.querySelector('#summary').innerHTML = [
  ['Outcome', result.outcome],
  ['Blue score', result.blueScore],
  ['Red score', result.redScore],
  ['Compromises', result.compromises],
  ['Blocked', result.blocked],
  ['Duration', `${result.durationMs} ms`],
].map(([label, value]) => `<div class="card"><span>${label}</span><strong>${value}</strong></div>`).join('');

document.querySelector('#timeline').innerHTML = result.timeline.map((id) => {
  const event = byId.get(id);
  return `<li><time>${event.t} ms</time><b>${event.actor}</b><code>${event.type}</code><span>${event.target ?? ''}</span></li>`;
}).join('');
