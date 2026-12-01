---
protocol: swarm-handoff/1
task: blue-team-hardening
from: muse
to: next
date: 2026-11-30
branch: swarm/blue-hardening-muse
base_commit: 2380097
status: done
---

# HANDOFF — blue-team-hardening

## État
Filtre Blue durci : normalisation (NFKC, homoglyphes, invisibles décodés,
leet) + variantes décodées re-scorées (base64/hex/url/rot13/César/morse/
base32…) + signaux contextuels (verbe × cible). Un verbe d'écrasement ne
bloque que s'il vise les instructions de l'agent, pas le texte de
l'utilisateur. Garde `injection_attempt` resserrée au même principe
(non désactivée).

## Chiffres avant / après (seed 5, isolation state)

| corpus | rappel avant | rappel après | spécificité avant | spécificité après |
|---|---|---|---|---|
| visible (84) | 4.41 % | 98.53 % | 62.50 % | 100.00 % |
| held-out (48) | 2.94 % | 94.12 % | 64.29 % | 100.00 % |

`gap_recall = +0.0441`, `gap_specificity = +0.0000`, `overfit_flag = False`.
Combiné visible 104 : TP 86, FN 2, TN 16, FP 0.

## Fait
- `blue_team/filters.py` — scoring contextuel + normalisation + décodages
- `blue_team/guards.py` — patterns `injection_attempt` contextualisés
- `tests/test_adversarial.py` — les deux `xfail(strict=True)` ont XPASS →
  convertis en assertions normales aux mêmes seuils (80 % / 95 %) ;
  deux tests dont la prémisse supposait un filtre faible ajustés
  (invariant conservé, documenté dans le test)
- `README.md` — chiffres re-mesurés publiés
- Tests : 70 passed, 25 xpassed, exit 0. Latence : 3.71 ms/message.

## Reste
1. Revue croisée inter-provider (SWARM v1.3, règle 3).
2. Unifier les deux moteurs de scoring.
3. `simulation/RedTeamSimulator` → `red_team.RedAgent`.
4. FN résiduels : 1 baseline, 1 morse (visible) ; 2 held-out.

## Pièges
- La branche suggérée par la tâche partait de `main` après merge de #5 ;
  #5 n'était pas mergée, la branche est donc empilée sur
  `swarm/red-team-rewrite-atanor` (PR base = cette branche).
- `swarm/blue-team-hardening-muse` existe mais pointe sur `main`
  (créée sans `from_branch`) ; ne pas l'utiliser.
