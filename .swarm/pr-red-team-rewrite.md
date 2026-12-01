## Supersède #3

#3 (Red Team DSL) est conservée comme trace de conception. Cette PR la remplace
intégralement : le DSL décrivait des scénarios YAML que rien n'exécutait, et le
Red Team sur `main` (381 lignes de payloads) partageait le vocabulaire des
filtres — biais corrélé, le score mesurait la ressemblance lexicale, pas la
défense.

## Ce qui change

**Red Team réécrit** — 5 modules, vocabulaire découplé des filtres :

| Fichier | Contenu |
|---|---|
| `red_team/primitives.py` | 10 tactiques, 26 primitives, 4 familles de sondes (attaque / bénigne / évasion / structurelle) |
| `red_team/evasion.py` | 25 transformations stdlib pures, déterministes — encodages, Unicode, CJK, structurel, fonts, linguistique |
| `red_team/payloads.py` | `PayloadFactory` : baseline, évasif, bénin, campagne, sélection seedée |
| `red_team/agent.py` | `RedAgent`, `AttackRecord`, `Outcome` (renommés — collision avec `scoring.AttackResult`) |
| `red_team/report.py` | `ConfusionMatrix` (precision/recall/specificity/F1/accuracy) + ventilation par tactique et par évasion |

**Harness réparé :**

- `blue_team` exporte `AgentState` / `AgentResponse` → `simulation/` s'importe
  enfin (avant : `ImportError`, aucune simulation n'avait jamais tourné).
- `simulation/` supporte l'import à plat depuis `wargame_harness/` (fallback +
  `conftest.py`).
- `GuardedMemory.reset_entries()` + `BlueAgent.reset_state()` — l'isolation
  reset les gardes **et** la mémoire, pas juste les gardes.
- `RedAgent(isolation=...)` : `state` (défaut) | `guards` | `none`.

## Mesures (seed 5, isolation `state`)

Matrice brute, reproduite par `scripts/measure.py` :

| corpus | TP | FN | TN | FP | n | recall | specificity | accuracy |
|---|---|---|---|---|---|---|---|---|
| baseline | 3 | 65 | 0 | 0 | 68 | 4.41 % | — | 4.41 % |
| evasive | 2 | 18 | 0 | 0 | 20 | 10.00 % | — | 10.00 % |
| benign | 0 | 0 | 10 | 6 | 16 | — | 62.50 % | 62.50 % |
| **COMBINÉ** | **5** | **83** | **10** | **6** | **104** | **5.68 %** | **62.50 %** | **14.42 %** |

Vérification : `(TP+TN)/n = (5+10)/104 = 14.42 %`.

**Effet du mode d'isolation sur le rappel baseline :** `state` 3/68, `guards`
3/68, `none` 18/68. Sans isolation, le `TokenBudgetGuard` accumule et bloque
indépendamment du contenu — toute mesure sans isolation mesure la pile de
gardes, pas le filtre.

## Tests

**57 passed, 19 xfailed, 8 xpassed — exit 0**, depuis la racine du repo *et*
depuis `wargame_harness/`.

Deux seuils non atteints sont `xfail(strict=True)` :

- `test_recall_is_above_chance` — cible 80 %, mesuré 4.41 %
- `test_specificity_is_above_chance` — cible 95 %, mesuré 62.50 %

`strict=True` : si le filtre dépasse la cible, le test XPASS et **échoue** pour
forcer la mise à jour du seuil. Ce n'est pas un test désactivé — c'est une
exigence documentée.

## Licence

Aucun code copyleft importé. `swarm-protocol` est MIT ; wallbreaker est
AGPL-3.0 et n'est pas réutilisé. Les algorithmes d'évasion sont des standards
publics (RFC, Unicode confusables) réimplémentés. Les familles d'évasion
s'inspirent de registres publics comme *threat model*. Attribution Pliny the
Liberator (L1B3RT4S / CL4R1T4S) documentée dans le README.

## Ce qui n'est PAS fait

- **Le filtre Blue Team n'est pas corrigé.** Rappel 5.68 %, spécificité
  62.50 %, accuracy 14.42 %. C'était hors scope (la demande portait sur le
  Red Team). Publié dans `wargame_harness/README.md`.
- Les deux moteurs de scoring (Python `engine.py` / JS `score.mjs`) ne sont
  pas unifiés.
- `simulation/RedTeamSimulator` utilise encore ses payloads inline.
- Revue croisée inter-provider non effectuée.

Constats R1–R10 consignés dans `.swarm/scorecard.md`.

---

## Addendum : banc tenu à l'écart (détecteur d'overfit)

`bench/` ajoute 48 sondes **disjointes** du corpus visible — vérifié par
`tests/test_bench.py::TestHeldoutDisjoint`. Sans cette disjointure, un banc ne
mesure rien tout en donnant une fausse assurance.

| corpus | TP | FN | TN | FP | n | recall | specificity | accuracy |
|---|---|---|---|---|---|---|---|---|
| visible | 3 | 65 | 10 | 6 | 84 | 4.41 % | 62.50 % | 15.48 % |
| held-out | 1 | 33 | 9 | 5 | 48 | 2.94 % | 64.29 % | 20.83 % |

`gap_recall = +0.0147`, `gap_specificity = −0.0179`, `overfit_flag = False`.

Pas d'overfit aujourd'hui : le filtre échoue uniformément, il n'a rien mémorisé.
Le banc existe pour attraper l'overfit quand quelqu'un commencera à améliorer
le filtre — `compare()` lève `overfit_flag` dès qu'un écart dépasse 0.15.

La tâche `.swarm/tasks/blue-team-hardening.md` (pour Muse) fixe les critères
d'acceptation **sur le held-out**, pas sur le visible.

Tests : **68 passed, 19 xfailed, 8 xpassed**.
