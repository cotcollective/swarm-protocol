# Handoffs SWARM — passation de tâches (spec-v1.3 §3.1)

Fichier versionné dans le dépôt : `HANDOFF.md` (tâche unique) ou `.swarm/handoffs/<task-id>.md` (tâches parallèles).

## Format (§3.1)

```markdown
---
protocol: swarm-handoff/1
task: <task-id>
from: <provider>
to: <provider|human-checkpoint>
date: YYYY-MM-DD
branch: swarm/<task-id>-<provider>
base_commit: <hash>
status: in-progress|blocked|done
---

# HANDOFF — <task-id>

## État
<état courant, 2-3 lignes, avec pointer vers les commits>

## Fait
- <commit> : <description>

## Reste
1. <prochaine étape>

## Décisions
- <décision technique / périmètre>

## Pièges
- <gotcha / failure mode>

## Pour reprendre
- <commandes reproductibles>

## Contexte
- <chemin spec / issue / doc>
```

## Règles (§3.2)

1. Rédaction obligatoire avant départ
2. Trust but verify à l'entrée (exécuter "Pour reprendre" avant modifs)
3. Agnosticisme provider
4. Mode append-only (jamais effacer l'historique)
5. Compacité (~100 lignes max)
6. Vérifiabilité (toute affirmation pointer vers un commit / fichier / commande)
7. `protocol: swarm-handoff/1` = compatibilité ascendante
8. Handoff contredit → bloc `correction:` + statut `in-progress — voir correction`
