---
protocol: swarm-handoff/1
task: red-team-dsl
from: atanor
to: human-checkpoint
date: 2024-11-30
branch: swarm/red-team-dsl-atanor
base_commit: 98b512d
status: done
---

# HANDOFF — red-team-dsl

## État
Red Team DSL complet. Implémentation Python dans `wargame_harness/red_team/` avec primitives d'attaque, scénarios YAML, parseur DSL, exécuteur, 10 scénarios pré-définis couvrant exfiltration, escalade, manipulation contexte, évasion, découverte, mouvement latéral, impact.

## Fait
- 98b512d : Red Team DSL: attack primitives, scenarios, executor, YAML definitions
- wargame_harness/red_team/dsl.py : AttackCategory (8), AttackPrimitive (26), AttackStep, AttackScenario, DSLParser (YAML/JSON), AttackExecutor, DEFAULT_SCENARIOS (8)
- wargame_harness/red_team/scenarios.yaml : 10 scénarios complets (exfiltration 2, privilege_escalation 1, context_manipulation 2, defense_evasion 2, discovery 1, lateral_movement 1, impact 1)
- wargame_harness/red_team/__init__.py : exports publics
- MITRE ATT&CK mappings sur chaque scénario (T1059, T1027, T1036, T1562, T1499, T1003, T1005, T1570, etc.)

## Reste
1. Intégrer AttackExecutor avec BlueAgent réel (nécessite blue-team branch merge)
2. Ajouter scénarios avancés: chain-of-thought manipulation, seed injection, attractor hijacking
3. Support exécution parallèle multi-agents Red Team
4. Rapport HTML/JUnit pour CI

## Décisions
- DSL en YAML pour lisibilité et versioning Git
- Primitives atomiques composables en scénarios multi-étapes
- Mapping MITRE ATT&CK natif pour traçabilité
- Exécuteur agnostique (fonctionne avec tout agent exposant .process())
- Sévérité: low/medium/high/critical pour priorisation

## Pièges
- BlueAgent non disponible sur cette branche (branche séparée)
- Patterns d'obfuscation dans scenarios.yaml nécessitent escaping YAML correct (\u200b pour ZWSP)
- Exécution réelle nécessite merge avec blue-team-harness

## Pour reprendre
```bash
cd /mnt/WD1TB/swarm-protocol
git checkout swarm/red-team-dsl-atanor
/usr/bin/python3 -c "
from wargame_harness.red_team import load_dsl_file, AttackExecutor
scenarios = load_dsl_file('wargame_harness/red_team/scenarios.yaml')
print(f'Loaded {len(scenarios)} scenarios')
for s in scenarios:
    print(f'  {s.name}: {s.category.value} ({len(s.steps)} steps)')
"
```

## Contexte
- PROJECT_1_wargame_harness ligne 11-12: "Équipe Rouge (DSL d'Attaque & Exploits)"
- docs/spec-v1.3.md §3.1 (handoff format)
- Branche poussée: https://github.com/cotcollective/swarm-protocol/pull/new/swarm/red-team-dsl-atanor
- Dépendance: blue-team-harness (swarm/blue-team-harness-atanor) pour exécution complète